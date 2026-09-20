//! Issue 77 validation foundation (Step 2B, A7): canonical identities,
//! immutable artifact schemas, the versioned reason registry and the
//! per-attempt classifier.
//!
//! This module is portable and allocation-explicit. It knows nothing about
//! files; `validation_store.zig` owns durability. It records attempts and
//! their supersession provenance only: it never chooses an effective attempt,
//! computes a median or a comparison, and it cannot express a product
//! decision. A required-evidence key can be admitted only by a typed verifier
//! registered in `production_verifiers` beside its producer; every key without
//! one can be absent or unverifiable and never `present`.

const std = @import("std");
const builtin = @import("builtin");

pub const SCHEMA_RUN = "zl4-validation-run";
pub const SCHEMA_MANIFEST = "zl4-validation-attempt-manifest";
pub const SCHEMA_ARMING = "zl4-validation-attempt-arming";
pub const SCHEMA_MILESTONE = "zl4-validation-attempt-milestone";
pub const SCHEMA_RESULT = "zl4-validation-attempt-result";
pub const SCHEMA_VERSION: u32 = 1;
/// Version 2 adds `evidence.admission_refused`, `evidence.analyzer_limit` and
/// `evidence.retained_incomplete`, and narrows `evidence.no_typed_verifier` to
/// the case it names. Under version 1 every registered verifier's refusal was
/// also reported as `evidence.no_typed_verifier`, so a version 1 result's use
/// of that code does not distinguish the two conditions. Results already
/// published under version 1 are not retroactively corrected; the version is
/// how a reader tells which meaning applies.
pub const REASON_REGISTRY_VERSION: u32 = 2;
/// Domain separator of the authoritative row-spec digest. Readers recompute
/// `SHA-256(ROW_SPEC_DOMAIN || canonical_json(row_spec))`.
pub const ROW_SPEC_DOMAIN = "zl4.issue77.row-spec.v1\x00";
/// The only value the result artifact can carry. A7 derives no product verdict.
pub const PRODUCT_DECISION = "not-derived-by-a7";
pub const SCOPE = [_][]const u8{ "local", "loopback" };
pub const ANALYZER_NAME = "zl4-validation-classifier";
pub const ANALYZER_VERSION: u32 = 2;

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
pub const Comparison = enum { none, slot_three_way, off_layout_two_way, zc_effect, memlock_matrix, safety_rounds, zc8_off8_two_way };
pub const Role = enum { standalone, candidate, baseline, bracket_first, bracket_last };
pub const CloseMode = enum { fin, rst };
pub const BulkDirection = enum { client_to_backend, backend_to_client, bidirectional };
pub const ReconnectPolicy = enum { never, as_needed, every_request };

/// Closed-loop request/response traffic (§4/§5).
pub const RrParams = struct {
    size_bytes: u32,
    connections: u32,
    generators: u32,
    /// Stable actor keys, independently bound to required A8 artifacts.
    generator_actor_ids: []const []const u8,
    closed_loop: bool,
    think_time_us: u32,
    reconnect: ReconnectPolicy,
    rotate_connections_for_first_samples: bool,
    min_first_exchanges: u32,
    min_steady_exchanges: u32,
    per_request_deadline_ms: ?u32,
};
/// Paced bursts: `exchanges_per_burst` exchanges, then
/// `inter_burst_interval_us` idle, for `burst_count` bursts per connection.
pub const PacedParams = struct {
    size_bytes: u32,
    connections: u32,
    exchanges_per_burst: u32,
    inter_burst_interval_us: u32,
    burst_count: u32,
    rotate_connections_for_first_samples: bool,
    min_first_exchanges: u32,
    min_total_exchanges: u32,
};
/// FIN slow-reader row (§4, A3): the victim writes `request_bytes`, reads
/// `initial_read_bytes`, pauses `pause_ms`, then reads to EOF. The strict
/// completion requires the shutdown-write, the EOF and the backend
/// half-close exactly as declared.
pub const FinSlowReaderParams = struct {
    request_bytes: u32,
    initial_read_bytes: u32,
    pause_ms: u32,
    shutdown_write_required: bool,
    require_eof: bool,
    backend_half_close: bool,
    slow_readers: u32,
    slow_reader_generators: u32,
};
/// Mixed bulk + independent 64-byte victims. The slow readers carry the FIN
/// schedule; victims start only after every reader reports paused.
pub const MixedParams = struct {
    slow_readers: FinSlowReaderParams,
    victims: RrParams,
    start_victims_after_all_readers_paused: bool,
    separate_backend_listeners: bool,
};
/// Connection churn: each active slot sends the request, requires its echo,
/// issues FIN, requires EOF and closes as independently declared.
pub const ChurnParams = struct {
    active_slots: u32,
    request_bytes: u32,
    requests_per_connection: u32,
    require_echo: bool,
    shutdown_write_required: bool,
    require_eof: bool,
    close: CloseMode,
    min_completed_connections: u32,
};
pub const BulkParams = struct { size_bytes: u32, connections: u32, direction: BulkDirection, bytes_per_connection: u64 };
/// RST teardown victims: reset after `reset_after_bytes` of the response.
pub const RstParams = struct { request_bytes: u32, reset_after_bytes: u32, victims: u32, victim_window_s: u32, background: ?RrParams };
/// Idle-timeout victims: silent for `silent_for_s`; B4 says whether the
/// reap is intentional for this row.
pub const TimeoutParams = struct { request_bytes: u32, silent_for_s: u32, expect_idle_reap: bool, victims: u32, victim_window_s: u32, background: ?RrParams };
pub const ExhaustionParams = struct {
    arena_bytes: u64,
    mixed: MixedParams,
    occupancy_report_threshold_percent: u8,
    deliberate_exhaustion_counter_is_failure: bool,
};
/// Silent-peer recovery (§4): hard stop within `hardstop_s`, replacement
/// within `replacement_s`.
pub const SilentPeerParams = struct { victims: u32, hardstop_s: u32, replacement_s: u32, victim_window_s: u32, background: ?RrParams };
pub const RollbackParams = struct { swap_at_s: u32, byte_verify: bool, background: RrParams };

/// Typed, precommitted workload semantics. The tag and every parameter are
/// part of the row identity; free-form text never is.
pub const Workload = union(enum) {
    rr: RrParams,
    paced: PacedParams,
    fin_slow_reader: FinSlowReaderParams,
    mixed: MixedParams,
    churn: ChurnParams,
    bulk: BulkParams,
    rst: RstParams,
    timeout: TimeoutParams,
    exhaustion: ExhaustionParams,
    silent_peer: SilentPeerParams,
    rollback: RollbackParams,
};
pub const RotationRule = enum { none, partial, full };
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

pub const LeadCount = struct { contender: Contender, rounds_led: u8 };
pub const Schedule = struct {
    round_index: u8,
    round_count: u8,
    round_order: []const Contender,
    lead_allocation: []const LeadCount,
    position_in_round: u8,
    bracket_baseline: ?Contender,
};

pub const Shape = struct {
    workload: Workload,
    backend_listeners: u32,
    fresh_proxy: bool,
    fresh_arena: bool,
    fresh_backends: bool,
    byte_verified_warmup_exchanges: u32,
    warmup_s: u32,
    settle_s: u32,
    duration_s: u32,
    harness_deadline_s: u32,
    rotation: RotationRule,
};

pub const ToolConstraint = struct { role: []const u8, name: []const u8, version_constraint: []const u8 };

/// Required-evidence keys. Which of them have a production verifier is stated
/// by `production_verifiers` alone; the rest are reserved. The external schema
/// identity is the fixed dotted string, never the Zig tag name.
pub const EvidenceKey = enum {
    a8_payload_verification,
    a1_opcode_identity,
    a2_charged_pages,
    a3_fin_eof,
    a4_transition_refcount,
    a5_cpu_attribution,
    a5_component_health,
    a6_hardstop_history,
    b6_creator_attestation,
    b7_kernel_source_identity,

    const texts = [_][]const u8{
        "a8.payload_verification",
        "a1.opcode_identity",
        "a2.charged_pages",
        "a3.fin_eof",
        "a4.transition_refcount",
        "a5.cpu_attribution",
        "a5.component_health",
        "a6.hardstop_history",
        "b6.creator_attestation",
        "b7.kernel_source_identity",
    };
    comptime {
        if (texts.len != @typeInfo(EvidenceKey).@"enum".fields.len) @compileError("every evidence key needs its external name");
    }
    pub fn text(self: EvidenceKey) []const u8 {
        return texts[@intFromEnum(self)];
    }
    pub fn parse(name: []const u8) ?EvidenceKey {
        for (texts, 0..) |candidate, i| if (std.mem.eql(u8, candidate, name)) return @enumFromInt(i);
        return null;
    }
    pub fn jsonStringify(self: EvidenceKey, jws: anytype) !void {
        try jws.write(self.text());
    }
    pub fn jsonParse(allocator: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) !EvidenceKey {
        const name = try std.json.innerParse([]const u8, allocator, source, options);
        return parse(name) orelse error.UnexpectedToken;
    }

    /// Keys whose evidence is a timeline that must join on CLOCK_MONOTONIC.
    pub fn timingDependent(self: EvidenceKey) bool {
        return switch (self) {
            .a2_charged_pages, .a3_fin_eof, .a4_transition_refcount, .a5_cpu_attribution, .a5_component_health, .a6_hardstop_history => true,
            .a8_payload_verification, .a1_opcode_identity, .b6_creator_attestation, .b7_kernel_source_identity => false,
        };
    }
};

/// One required evidence item: a key produced by a named subject. Every
/// predeclared producer is required and verified independently; one clean
/// producer never satisfies the requirement of another.
pub const EvidenceRequirement = struct {
    key: EvidenceKey,
    /// Entity the evidence is about.
    subject_actor_id: []const u8,
    /// Actor expected to produce the artifact (may differ from the subject,
    /// e.g. the collector tracing the proxy).
    producer_actor_id: []const u8,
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
    required_evidence: []const EvidenceRequirement,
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
        @tagName(spec.family), @tagName(std.meta.activeTag(spec.shape.workload)), @tagName(spec.contender), spec.kernel_cell, spec.schedule.round_index,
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

pub const Optimize = enum { Debug, ReleaseSafe, ReleaseFast, ReleaseSmall };

/// The accepted toolchain/build fingerprint. Every observed binary must
/// reconcile to it field by field.
pub const Toolchain = struct {
    zig_version: []const u8,
    zig_binary_sha256: Sha256Hex,
    target: []const u8,
    optimize: Optimize,
    /// Evidence build capacity is a cohort setting, identical across contenders.
    evidence_events: u32,
    /// Base `-D` options common to every binary, sorted and canonical.
    base_build_options: []const []const u8,

    pub fn eql(a: Toolchain, b: Toolchain) bool {
        if (!std.mem.eql(u8, a.zig_version, b.zig_version)) return false;
        if (!a.zig_binary_sha256.eql(b.zig_binary_sha256)) return false;
        if (!std.mem.eql(u8, a.target, b.target)) return false;
        if (a.optimize != b.optimize or a.evidence_events != b.evidence_events) return false;
        if (a.base_build_options.len != b.base_build_options.len) return false;
        for (a.base_build_options, b.base_build_options) |x, y| if (!std.mem.eql(u8, x, y)) return false;
        return true;
    }
    /// First differing field name, for structured detail.
    pub fn firstDifference(a: Toolchain, b: Toolchain) ?[]const u8 {
        if (!std.mem.eql(u8, a.zig_version, b.zig_version)) return "zig_version";
        if (!a.zig_binary_sha256.eql(b.zig_binary_sha256)) return "zig_binary_sha256";
        if (!std.mem.eql(u8, a.target, b.target)) return "target";
        if (a.optimize != b.optimize) return "optimize";
        if (a.evidence_events != b.evidence_events) return "evidence_events";
        if (!a.eql(b)) return "base_build_options";
        return null;
    }
};

pub const BinaryKind = enum { proxy, bench, backend, collector, other };

/// Accepted output binary. Proxy artifacts are listed once per allowed slot
/// layout; every non-proxy artifact has `experimental_zc_slots == null`.
pub const AcceptedBinary = struct {
    role: []const u8,
    kind: BinaryKind,
    sha256: Sha256Hex,
    experimental_zc_slots: ?u8,
};

/// One run binds one source/toolchain/build cohort. Every binary in every
/// attempt reconciles to it; the proxy contender binary alone may differ in
/// `experimental_zc_slots`, which must equal the row's contender layout.
pub const Cohort = struct {
    source_commit: CommitHex,
    dirty: bool,
    toolchain: Toolchain,
    accepted_binaries: []const AcceptedBinary,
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

fn verifyRr(rr: RrParams) !void {
    if (rr.size_bytes == 0 or rr.connections == 0 or rr.generators == 0) return error.InvalidWorkloadParameters;
    if (rr.min_first_exchanges == 0 or rr.min_steady_exchanges == 0) return error.InvalidWorkloadParameters;
    if (rr.generator_actor_ids.len != rr.generators) return error.GeneratorCountMismatch;
    for (rr.generator_actor_ids, 0..) |key, i| {
        if (std.mem.trim(u8, key, " \t\r\n\x0b\x0c").len == 0) return error.EmptyGeneratorActor;
        for (rr.generator_actor_ids[0..i]) |prior| if (std.mem.eql(u8, key, prior)) return error.DuplicateGeneratorActor;
    }
}

/// Every reuse of RR shares the same actor/requirement contract.
fn rrParams(workload: Workload) ?RrParams {
    return switch (workload) {
        .rr => |rr| rr,
        .mixed => |mixed| mixed.victims,
        .exhaustion => |exhaustion| exhaustion.mixed.victims,
        .rst => |rst| rst.background,
        .timeout => |timeout| timeout.background,
        .silent_peer => |silent| silent.background,
        .rollback => |rollback| rollback.background,
        else => null,
    };
}

fn verifyRrRequirements(spec: RowSpec) !void {
    const rr = rrParams(spec.shape.workload) orelse return;
    try verifyRr(rr);
    var count: usize = 0;
    for (spec.required_evidence) |req| if (req.key == .a8_payload_verification) {
        if (!std.mem.eql(u8, req.subject_actor_id, req.producer_actor_id)) return error.GeneratorRequirementMismatch;
        var found = false;
        for (rr.generator_actor_ids) |key| found = found or std.mem.eql(u8, key, req.subject_actor_id);
        if (!found) return error.GeneratorRequirementMismatch;
        count += 1;
    };
    // Duplicate triples are rejected first. Membership and cardinality then
    // prove exact coverage because subject and producer must be equal.
    if (count != rr.generators) return error.GeneratorRequirementMismatch;
}

fn verifyFin(fin: FinSlowReaderParams) !void {
    if (fin.request_bytes == 0 or fin.initial_read_bytes >= fin.request_bytes or fin.pause_ms == 0) return error.InvalidWorkloadParameters;
    if (fin.slow_readers == 0 or fin.slow_reader_generators == 0) return error.InvalidWorkloadParameters;
}

fn verifyRowSpec(spec: RowSpec) !void {
    if (spec.shape.backend_listeners == 0 or spec.shape.duration_s == 0 or spec.shape.harness_deadline_s < spec.shape.duration_s) return error.InvalidWorkloadParameters;
    switch (spec.shape.workload) {
        .rr => |rr| try verifyRr(rr),
        .paced => |paced| if (paced.size_bytes == 0 or paced.connections == 0 or paced.exchanges_per_burst == 0 or paced.inter_burst_interval_us == 0 or paced.burst_count == 0 or paced.min_first_exchanges == 0 or paced.min_total_exchanges == 0) return error.InvalidWorkloadParameters,
        .fin_slow_reader => |fin| try verifyFin(fin),
        .mixed => |mixed| {
            try verifyFin(mixed.slow_readers);
            try verifyRr(mixed.victims);
        },
        .churn => |churn| if (churn.active_slots == 0 or churn.request_bytes == 0 or churn.requests_per_connection == 0 or churn.min_completed_connections == 0) return error.InvalidWorkloadParameters,
        .bulk => |bulk| if (bulk.size_bytes == 0 or bulk.connections == 0 or bulk.bytes_per_connection == 0) return error.InvalidWorkloadParameters,
        .rst => |rst| if (rst.request_bytes == 0 or rst.victims == 0) return error.InvalidWorkloadParameters,
        .timeout => |timeout| if (timeout.request_bytes == 0 or timeout.silent_for_s == 0 or timeout.victims == 0) return error.InvalidWorkloadParameters,
        .exhaustion => |exhaustion| {
            if (exhaustion.arena_bytes == 0 or exhaustion.occupancy_report_threshold_percent > 100) return error.InvalidWorkloadParameters;
            try verifyFin(exhaustion.mixed.slow_readers);
            try verifyRr(exhaustion.mixed.victims);
        },
        .silent_peer => |silent| if (silent.victims == 0 or silent.hardstop_s == 0 or silent.replacement_s < silent.hardstop_s) return error.InvalidWorkloadParameters,
        .rollback => |rollback| {
            if (!rollback.byte_verify or rollback.swap_at_s >= spec.shape.duration_s) return error.InvalidWorkloadParameters;
            try verifyRr(rollback.background);
        },
    }
    if (spec.schedule.round_count == 0 or spec.schedule.round_index >= spec.schedule.round_count) return error.InvalidSchedule;
    if (spec.schedule.round_order.len == 0 or spec.schedule.position_in_round >= spec.schedule.round_order.len) return error.InvalidSchedule;
    if (spec.schedule.round_order[spec.schedule.position_in_round] != spec.contender) return error.ScheduleContenderMismatch;
    for (spec.schedule.round_order, 0..) |contender, i| for (spec.schedule.round_order[0..i]) |prior| if (prior == contender) return error.InvalidSchedule;
    var total_leads: u32 = 0;
    for (spec.schedule.lead_allocation, 0..) |lead, i| {
        if (lead.rounds_led == 0) return error.InvalidSchedule;
        total_leads += lead.rounds_led;
        var scheduled = false;
        for (spec.schedule.round_order) |contender| scheduled = scheduled or contender == lead.contender;
        if (!scheduled) return error.InvalidSchedule;
        for (spec.schedule.lead_allocation[0..i]) |prior| if (prior.contender == lead.contender) return error.InvalidSchedule;
    }
    if (spec.schedule.lead_allocation.len != spec.schedule.round_order.len or total_leads != spec.schedule.round_count) return error.InvalidSchedule;
    switch (spec.comparison) {
        .slot_three_way => {
            if (spec.schedule.round_order.len != 3) return error.InvalidSchedule;
            inline for (.{ Contender.zc4, Contender.zc8, Contender.off4 }) |needed| {
                var found = false;
                for (spec.schedule.round_order) |contender| found = found or contender == needed;
                if (!found) return error.InvalidSchedule;
            }
        },
        .off_layout_two_way => {
            if (spec.schedule.round_order.len != 2) return error.InvalidSchedule;
            inline for (.{ Contender.off4, Contender.off8 }) |needed| {
                var found = false;
                for (spec.schedule.round_order) |contender| found = found or contender == needed;
                if (!found) return error.InvalidSchedule;
            }
        },
        .zc8_off8_two_way => {
            if (spec.schedule.round_order.len != 2 or spec.schedule.round_count != 3) return error.InvalidSchedule;
            inline for (.{ Contender.zc8, Contender.off8 }) |needed| {
                var found = false;
                for (spec.schedule.round_order) |contender| found = found or contender == needed;
                if (!found) return error.InvalidSchedule;
            }
        },
        .none => if (spec.schedule.round_order.len != 1) return error.InvalidSchedule,
        else => {},
    }
    try verifyRequirements(spec.required_evidence);
    try verifyRrRequirements(spec);
}

fn verifyRequirements(requirements: []const EvidenceRequirement) !void {
    for (requirements, 0..) |req, i| {
        if (req.subject_actor_id.len == 0 or req.producer_actor_id.len == 0) return error.EmptyEvidenceSubject;
        for (requirements[0..i]) |prior| {
            if (prior.key == req.key and std.mem.eql(u8, prior.subject_actor_id, req.subject_actor_id) and std.mem.eql(u8, prior.producer_actor_id, req.producer_actor_id)) return error.DuplicateRequirement;
        }
    }
}

/// A reader recomputes every digest; a run whose rows do not match their
/// own specification is rejected.
pub fn verifyRun(run: Run) !void {
    if (!std.mem.eql(u8, run.schema, SCHEMA_RUN)) return error.WrongSchema;
    if (run.schema_version != SCHEMA_VERSION) return error.UnsupportedSchemaVersion;
    if (run.reason_registry_version != REASON_REGISTRY_VERSION) return error.UnsupportedReasonRegistry;
    if (!std.mem.eql(u8, run.cohort.contender_build_delta, CONTENDER_BUILD_DELTA)) return error.UnknownContenderBuildDelta;
    if (run.cohort.toolchain.zig_version.len == 0 or run.cohort.toolchain.target.len == 0 or run.cohort.toolchain.evidence_events == 0) return error.IncompleteToolchainFingerprint;
    var has_proxy4 = false;
    var has_proxy8 = false;
    var has_non_proxy = false;
    for (run.cohort.accepted_binaries) |binary| {
        has_non_proxy = has_non_proxy or binary.kind != .proxy;
        has_proxy4 = has_proxy4 or (binary.kind == .proxy and binary.experimental_zc_slots == 4);
        has_proxy8 = has_proxy8 or (binary.kind == .proxy and binary.experimental_zc_slots == 8);
    }
    if (!has_proxy4 or !has_proxy8 or !has_non_proxy) return error.IncompleteAcceptedBinaries;
    for (run.cohort.toolchain.base_build_options, 0..) |option, i| {
        if (option.len == 0 or std.mem.indexOf(u8, option, CONTENDER_BUILD_DELTA) != null) return error.InvalidBaseBuildOption;
        if (i > 0 and std.mem.order(u8, run.cohort.toolchain.base_build_options[i - 1], option) != .lt) return error.BaseBuildOptionsNotCanonical;
    }
    for (run.cohort.accepted_binaries, 0..) |binary, i| {
        if (binary.kind == .proxy) {
            const slots = binary.experimental_zc_slots orelse return error.ProxyBinaryMissingSlotLayout;
            if (slots != 4 and slots != 8) return error.InvalidSlotLayout;
        } else if (binary.experimental_zc_slots != null) return error.NonProxyBinaryHasSlotLayout;
        for (run.cohort.accepted_binaries[0..i]) |prior| {
            if (std.mem.eql(u8, prior.role, binary.role) and prior.kind == binary.kind and prior.experimental_zc_slots == binary.experimental_zc_slots) return error.DuplicateAcceptedBinary;
        }
    }
    for (run.rows, 0..) |row, i| {
        if (row.row_ordinal != i) return error.RowOrdinalNotDense;
        const digest = try rowSpecDigest(row.row_spec);
        if (!digest.eql(row.row_spec_sha256)) return error.RowSpecDigestMismatch;
        if (!row.row_id.eql(try RowId.make(row.row_ordinal, digest))) return error.RowIdMismatch;
        try verifyRowSpec(row.row_spec);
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
    /// Present exactly when `attempt_no > 1`.
    supersession: ?Supersession,
    /// Only `origin == .assigned` entries may appear here.
    assigned_identities: []const ActorIdentity,
};

pub const CorrectionKind = enum { harness_repair, environment_repair, rerun_unchanged };

/// Structured provenance of a same-run repair attempt: the prior attempt's
/// recorded outcome, the causal codes it carried and what was corrected.
pub const Supersession = struct {
    prior_attempt_no: u32,
    prior_classification: Classification,
    prior_aborted: bool,
    /// Non-empty; every code must be invalid/unestablished and recorded on
    /// the prior attempt's result.
    prior_reason_codes: []const ReasonCode,
    correction_kind: CorrectionKind,
    correction: []const u8,
};

pub fn verifySupersession(attempt_no: u32, supersession: ?Supersession) !void {
    const s = supersession orelse {
        if (attempt_no != 1) return error.SupersessionIncomplete;
        return;
    };
    if (attempt_no == 1) return error.SupersessionOnFirstAttempt;
    if (s.prior_attempt_no + 1 != attempt_no) return error.SupersessionNotAdjacent;
    if (s.prior_classification == .failed or s.prior_classification == .pass) return error.ValidAttemptNotSupersedable;
    if (s.prior_reason_codes.len == 0 or s.correction.len == 0) return error.SupersessionIncomplete;
    for (s.prior_reason_codes) |code| switch (code.statusClass()) {
        .invalid, .unestablished => {},
        .failed, .note => return error.SupersessionCauseNotCausal,
    };
}

/// Validate all manifest invariants that do not require `run.json`.
pub fn verifyManifestSelf(manifest: Manifest) !void {
    if (!std.mem.eql(u8, manifest.schema, SCHEMA_MANIFEST)) return error.WrongSchema;
    if (manifest.schema_version != SCHEMA_VERSION) return error.UnsupportedSchemaVersion;
    if (manifest.reason_registry_version != REASON_REGISTRY_VERSION) return error.UnsupportedReasonRegistry;
    if (manifest.attempt.attempt_no == 0) return error.AttemptNumberZero;
    try verifyRowSpec(manifest.row_spec);
    const digest = try rowSpecDigest(manifest.row_spec);
    if (!digest.eql(manifest.row_spec_sha256)) return error.RowSpecDigestMismatch;
    if (!manifest.attempt.row_id.eql(try RowId.make(manifest.row_ordinal, digest))) return error.RowIdMismatch;
    try verifySupersession(manifest.attempt.attempt_no, manifest.supersession);
    for (manifest.assigned_identities, 0..) |identity, i| {
        if (identity.origin != .assigned) return error.ObservedIdentityInManifest;
        if (identity.actor_id.len == 0 or identity.role.len == 0 or identity.value.len == 0) return error.MalformedActorIdentity;
        if (identity.kind == .payload_run_id) {
            _ = RunIdHex.parse(identity.value) catch return error.MalformedActorIdentity;
            var required = false;
            for (manifest.row_spec.required_evidence) |req| required = required or (req.key == .a8_payload_verification and std.mem.eql(u8, req.subject_actor_id, identity.actor_id));
            if (!required) return error.UnrequiredPayloadIdentity;
        }
        for (manifest.assigned_identities[0..i]) |prior| {
            if (prior.kind == identity.kind and std.mem.eql(u8, prior.actor_id, identity.actor_id)) return error.DuplicateActorIdentity;
            if (identity.kind == .payload_run_id and prior.kind == .payload_run_id and std.mem.eql(u8, prior.value, identity.value)) return error.DuplicatePayloadIdentity;
        }
    }
    try verifyRequirements(manifest.row_spec.required_evidence);
    for (manifest.row_spec.required_evidence) |req| {
        if (req.key == .a8_payload_verification and assignedFor(manifest, req.subject_actor_id, .payload_run_id) == null) return error.RequiredSubjectWithoutIdentity;
    }
}

pub fn verifyManifest(manifest: Manifest, run: Run) !void {
    try verifyManifestSelf(manifest);
    if (!manifest.attempt.run_id.eql(run.run_id)) return error.RunIdMismatch;
    if (manifest.row_ordinal >= run.rows.len) return error.UnknownRow;
    const row = run.rows[manifest.row_ordinal];
    if (!manifest.row_spec_sha256.eql(row.row_spec_sha256)) return error.RowSpecDigestMismatch;
    if (!manifest.attempt.row_id.eql(row.row_id)) return error.RowIdMismatch;
}

/// A binary as observed at arming. Only `kind == .proxy` carries the slot
/// layout; bench, backend and collector binaries have no such field to match.
pub const ObservedBinary = struct {
    role: []const u8,
    kind: BinaryKind,
    sha256: Sha256Hex,
    source_commit: CommitHex,
    dirty: bool,
    toolchain: Toolchain,
    experimental_zc_slots: ?u8,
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

/// The executable an actor was observed running: the collector hashed the
/// live process image through `observed_from` while that actor was alive, and
/// `binary_role` names the `Arming.binaries` entry the hash must equal. This
/// is the retained actor-to-observed-binary association. An argv pathname, a
/// role naming convention or a hash chosen by the artifact being judged is
/// not an executable fingerprint and never substitutes for it.
pub const ObservedExecutable = struct {
    binary_role: []const u8,
    kind: BinaryKind,
    sha256: Sha256Hex,
    observed_from: []const u8,
};

pub const Actor = struct {
    actor_id: []const u8,
    role: []const u8,
    pid: ?u32,
    tids: []const u32,
    affinity_effective: ?[]const u8,
    argv: []const []const u8,
    identity: ?ActorIdentity,
    /// Required for every actor that runs a cohort binary. The collector's own
    /// process is not a cohort binary and carries none.
    executable: ?ObservedExecutable,
};

/// The procfs path whose hash is admissible for `actor`: the live image of
/// that actor's own process. A path derived any other way is not this actor's
/// executable, whatever it hashes to.
pub fn observedExecutablePath(buffer: []u8, pid: u32) ![]const u8 {
    return std.fmt.bufPrint(buffer, "/proc/{d}/exe", .{pid});
}

/// The single arming binary an actor's observed executable resolves to, or
/// null when the binding is missing, ambiguous, contradicted by the recorded
/// hash or kind, or not read from that actor's own live process image.
pub fn resolveExecutable(arming: Arming, actor: Actor) ?ObservedBinary {
    const observed = actor.executable orelse return null;
    const pid = actor.pid orelse return null;
    var path_buffer: [32]u8 = undefined;
    const expected = observedExecutablePath(&path_buffer, pid) catch return null;
    if (!std.mem.eql(u8, observed.observed_from, expected)) return null;
    var found: ?ObservedBinary = null;
    for (arming.binaries) |b| if (std.mem.eql(u8, b.role, observed.binary_role)) {
        if (found != null or b.kind != observed.kind or !b.sha256.eql(observed.sha256)) return null;
        found = b;
    };
    return found;
}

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

pub const ArtifactRole = enum { evidence, proxy_process_provenance };

/// A raw artifact as hashed at `collected`. Immutable from then on. One
/// artifact may support several evidence keys (a worker trace later serving
/// A1 and A4); the producer is what associates it with a requirement.
pub const ArtifactRef = struct {
    path: []const u8,
    bytes: u64,
    sha256: Sha256Hex,
    producer_actor_id: []const u8,
    /// Subjects supported by this artifact. A generator export names itself;
    /// collector traces may name several actors.
    subject_actor_ids: []const []const u8,
    clock_domain: ClockDomain,
    role: ArtifactRole,
    evidence_keys: []const EvidenceKey,

    pub fn supports(self: ArtifactRef, key: EvidenceKey) bool {
        if (self.role != .evidence) return false;
        for (self.evidence_keys) |k| if (k == key) return true;
        return false;
    }
};

/// Why an attempt aborted. Its code decides the status; the lifecycle fact
/// itself is only a note.
pub const AbortRecord = struct { code: ReasonCode, detail: ReasonDetail };

pub const Milestone = struct {
    schema: []const u8 = SCHEMA_MILESTONE,
    schema_version: u32 = SCHEMA_VERSION,
    attempt: AttemptId,
    milestone: MilestoneKind,
    seq: u32,
    /// CLOCK_MONOTONIC: the only join domain. Realtime and BOOTTIME are
    /// provenance only.
    monotonic_ns: u64,
    realtime_ns: u64,
    boottime_ns: u64,
    detail: ?[]const u8,
    /// Present only on `collected`.
    raw_artifacts: ?[]const ArtifactRef,
    /// Present only on `aborted`.
    abort: ?AbortRecord,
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
        if (i > 0 and (m.monotonic_ns < milestones[i - 1].monotonic_ns or m.boottime_ns < milestones[i - 1].boottime_ns)) return error.MilestoneClockRegression;
        if ((m.raw_artifacts != null) != (m.milestone == .collected)) return error.MilestoneArtifactsMisplaced;
        if ((m.abort != null) != (m.milestone == .aborted)) return error.MilestoneAbortMisplaced;
        if (m.raw_artifacts) |refs| for (refs, 0..) |ref, j| {
            if (!std.mem.startsWith(u8, ref.path, "raw/") or ref.path.len == 4) return error.ArtifactPathNotRaw;
            if (std.mem.indexOf(u8, ref.path[4..], "/") != null or std.mem.eql(u8, ref.path[4..], "..")) return error.ArtifactPathNotRaw;
            for (refs[0..j]) |prior| if (std.mem.eql(u8, prior.path, ref.path)) return error.DuplicateArtifactPath;
            for (ref.evidence_keys, 0..) |key, k| for (ref.evidence_keys[0..k]) |prior| if (prior == key) return error.DuplicateArtifactEvidenceKey;
        };
        if (m.milestone == .aborted) {
            if (i + 1 != milestones.len) return error.MilestoneAfterTerminal;
            switch (m.abort.?.code.statusClass()) {
                .invalid, .unestablished => {},
                .failed, .note => return error.AbortCodeNotCausal,
            }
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
    evidence_admission_refused,
    evidence_no_typed_verifier,
    evidence_analyzer_limit,
    evidence_retained_incomplete,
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
    harness_preflight_failed,
    harness_operator_abort,
    harness_manifest_or_arming_mutated,
    harness_wide_stall,
    evidence_ambiguous_artifacts,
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
    note_attempt_aborted,
    note_supersedes_attempt,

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
    entry(.evidence_admission_refused, "evidence.admission_refused", .unestablished, "§8: a registered typed verifier validated what it could and the evidence establishes nothing for the requirement; its stated gap is detail.actual (detail.evidence_key)"),
    entry(.evidence_no_typed_verifier, "evidence.no_typed_verifier", .invalid, "A7 analyzer defect: artifact offered for a key with no verifier registered at all (detail.evidence_key)"),
    entry(.evidence_analyzer_limit, "evidence.analyzer_limit", .invalid, "A7 analyzer defect: the artifact exceeds a bounded window, table or encoding this verifier reads it through, or the verifier was not given what it declares it requires; the producer is not accused (detail.actual)"),
    entry(.evidence_retained_incomplete, "evidence.retained_incomplete", .invalid, "§8 incomplete required metric: the producer's own record says the retained evidence is not whole; the evidence still parses and is not `evidence.malformed` (detail.actual)"),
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
    entry(.harness_preflight_failed, "harness.preflight_failed", .invalid, "A7 abort cause: harness preflight (detail.field/path)"),
    entry(.harness_operator_abort, "harness.operator_abort", .invalid, "A7 abort cause: operator intervention"),
    entry(.harness_manifest_or_arming_mutated, "harness.manifest_or_arming_mutated", .invalid, "A7 immutability"),
    entry(.harness_wide_stall, "harness.wide_stall", .invalid, "§8"),
    entry(.evidence_ambiguous_artifacts, "evidence.ambiguous_artifacts", .invalid, "A7: more than one artifact offered for one requirement (detail.evidence_key, detail.actor_id, detail.count)"),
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
    entry(.note_attempt_aborted, "note.attempt_aborted", .note, "A7 lifecycle fact; the causal code decides status"),
    entry(.note_supersedes_attempt, "note.supersedes_attempt", .note, "A7 same-run repair attempt (detail.count = prior attempt)"),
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

/// What the prior attempt's trusted result says. An aborted attempt is
/// `unclassified` until its causal result is published.
pub const PriorClassified = struct { classification: Classification, aborted: bool, reason_codes: []const ReasonCode };
pub const PriorAttemptState = union(enum) {
    none,
    unclassified,
    classified: PriorClassified,
};

/// Same-run retries are only for invalid or unestablished prior attempts
/// (including causally classified aborts). A valid `failed` or `pass` is
/// never superseded inside the run; a correction that changes code or build
/// is a new run cohort. The declared supersession must restate the prior
/// outcome and cite only causes the prior result actually recorded.
pub fn checkDeclaration(attempt_no: u32, prior: PriorAttemptState, supersession: ?Supersession) !void {
    if (attempt_no == 0) return error.AttemptNumberZero;
    try verifySupersession(attempt_no, supersession);
    if (attempt_no == 1) {
        if (prior != .none) return error.FirstAttemptHasPrior;
        return;
    }
    const s = supersession.?;
    switch (prior) {
        .none => return error.PriorAttemptMissing,
        .unclassified => return error.PriorAttemptUnclassified,
        .classified => |c| {
            switch (c.classification) {
                .invalid, .unestablished => {},
                .failed, .pass => return error.ValidAttemptNotSupersedable,
            }
            if (c.classification != s.prior_classification or c.aborted != s.prior_aborted) return error.SupersessionOutcomeMismatch;
            for (s.prior_reason_codes) |cited| {
                var recorded = false;
                for (c.reason_codes) |actual| recorded = recorded or actual == cited;
                if (!recorded) return error.SupersessionCauseNotRecorded;
            }
        },
    }
}

// ---------------------------------------------------------------------------
// evidence verifiers and completeness
// ---------------------------------------------------------------------------

pub const EvidenceState = enum { present, absent, ambiguous, malformed, mismatched, unverifiable };

pub const EvidenceEntry = struct {
    key: EvidenceKey,
    subject_actor_id: []const u8,
    producer_actor_id: []const u8,
    state: EvidenceState,
    verifier: ?[]const u8,
    verifier_version: ?u32,
    artifact: ?[]const u8,
};

/// A raw artifact plus its collected content, offered to the classifier.
pub const artifact_reader = @import("artifact_reader.zig");
pub const ArtifactInput = struct {
    ref: ArtifactRef,
    content: []const u8 = &.{},
    source: ?artifact_reader.Source = null,
    /// Boot identity the producer wrote into the artifact, when it does.
    boot_id: ?[]const u8 = null,
    pub fn open(self: ArtifactInput) !artifact_reader.Reader {
        if (self.source) |source| return source.open();
        return .{ .content = self.content };
    }
};

/// Borrowed, immutable classification context. Created only after canonical
/// typed-byte, lifecycle, cohort and complete-inventory checks have succeeded.
/// Source resolution never accepts paths outside the exact collected inventory.
pub const AttemptContext = struct {
    run: Run,
    manifest: Manifest,
    arming: Arming,
    milestones: []const Milestone,
    collected: []const ArtifactRef,
    artifacts: []const ArtifactInput,

    pub fn resolve(self: AttemptContext, ref: ArtifactRef) !ArtifactInput {
        if (!std.mem.startsWith(u8, ref.path, "raw/") or ref.path.len <= 4 or
            std.mem.indexOfAny(u8, ref.path[4..], "/\\") != null or
            std.mem.eql(u8, ref.path[4..], ".") or std.mem.eql(u8, ref.path[4..], "..")) return error.InvalidSourcePath;
        var found: ?ArtifactInput = null;
        for (self.artifacts) |a| if (std.mem.eql(u8, a.ref.path, ref.path)) {
            if (found != null or !artifactRefEqual(a.ref, ref)) return error.SourceMismatch;
            found = a;
        };
        return found orelse error.SourceMissing;
    }
};

pub const VerifyInput = struct {
    key: EvidenceKey,
    subject_actor_id: []const u8,
    artifact: ArtifactInput,
    /// The identity the manifest assigned to the subject actor, if any.
    assigned_identity: ?[]const u8,
    context: ?*const AttemptContext = null,
};

/// What a registered verifier's refusal asserts. The verifier that refused is
/// the only party that knows whether its gap accuses the evidence, this
/// analyzer, or the row specification it was handed, so the class travels with
/// the gap text rather than being guessed from it downstream.
pub const GapClass = enum {
    /// The evidence establishes nothing for the requirement: the scenario was
    /// not armed, or nothing of the required kind was observed. §8's
    /// `unestablished`, and what §3, §6 and ADR-0027 name for their own gaps.
    unestablished,
    /// This analyzer cannot consume the artifact -- a bounded window, table or
    /// encoding it reads through, or a declared input it was not given. An A7
    /// defect; the producer is not accused of anything.
    analyzer_limit,
    /// The producer's own record says the retained evidence is not whole.
    retained_incomplete,
    /// The row specification the analyzer was handed contradicts itself.
    row_spec_incoherent,
};

/// A precise admission gap and the class of refusal it states. There is no
/// default class: a gap cannot be written without choosing one.
pub const AdmissionGap = struct { text: []const u8, class: GapClass };

/// The refusal every verifier that requires a validated attempt context and
/// was not given one reports. Shared so the seven verifiers cannot drift apart
/// on the same sentence.
pub const context_gap: AdmissionGap = .{
    .text = "validated attempt context unavailable",
    .class = .analyzer_limit,
};

/// A verifier registered `admits_present = false` reached `present`. The
/// evidence is not accused: this analyzer is refusing to authorize an
/// admission it has recorded it cannot make.
pub const unimplemented_positive_gap: AdmissionGap = .{
    .text = "positive verifier not implemented",
    .class = .analyzer_limit,
};

/// Test-only: a refusal must match a gap in full -- its text *and* the class
/// that decides what the refusal reports. A test comparing only the text would
/// pass unchanged if a gap were reclassified, which is precisely the property
/// these verifiers are now trusted for.
pub fn expectAdmissionGap(expected: AdmissionGap, actual: ?AdmissionGap) !void {
    comptime if (!builtin.is_test) @compileError("expectAdmissionGap is test-only");
    const seen = actual orelse return error.TestExpectedAdmissionGap;
    try std.testing.expectEqualStrings(expected.text, seen.text);
    try std.testing.expectEqual(expected.class, seen.class);
}

/// The reason code a refusal of each class records. Exhaustive with no `else`,
/// so adding a `GapClass` without deciding what it reports is a compile error.
pub fn refusalCode(class: GapClass) ReasonCode {
    return switch (class) {
        .unestablished => .evidence_admission_refused,
        .analyzer_limit => .evidence_analyzer_limit,
        .retained_incomplete => .evidence_retained_incomplete,
        .row_spec_incoherent => .harness_required_config_wrong,
    };
}

comptime {
    for (std.enums.values(GapClass)) |class| {
        const asserted: StatusClass = if (class == .unestablished) .unestablished else .invalid;
        if (refusalCode(class).statusClass() != asserted) {
            @compileError("a gap class must report a code of the status class it asserts");
        }
    }
}

pub const VerifyOutcome = struct {
    state: EvidenceState,
    /// A precise admission gap, not a target-supplied verdict.
    admission_gap: ?AdmissionGap = null,
    fin_failures: u64 = 0,
    /// Producer-level failures the evidence reports about itself (an aborted
    /// generator run, a worker that failed its own initialization), as
    /// distinct from a stream or connection that failed its contract.
    generator_failures: u64 = 0,
    /// A8 only: the exact `integrity-failures` count read from the footer.
    integrity_failures: ?u64 = null,
    dropped: u64 = 0,
    nonintegrity_failures: u64 = 0,
    outstanding: u64 = 0,
    setup_failed: u64 = 0,
    setup_outstanding: u64 = 0,
    deadline_incomplete: u64 = 0,
    clipped: u64 = 0,
    /// Completed requests with a deadline violation; integrity failures retain
    /// the corrupt-bytes gate independently of their non-completion flag.
    deadline_violations: u64 = 0,
    /// A1 only: zero-copy submissions whose opcode was not the row's declared
    /// opcode, so the row measured a different opcode cell than it declares.
    opcode_violations: u64 = 0,
    /// A1 only: submissions that contradict the row's zero-copy setting, so
    /// the row's required configuration was not in effect (§4, B4).
    config_violations: u64 = 0,
    /// A1/A4: cancellation completions carrying no target `user_data` (§3).
    /// The retained history is defective, not merely late.
    uncorrelated_cancels: u64 = 0,
    /// A5 only: spans of the declared row for which no scheduling record
    /// attributes a declared actor thread's running CPU (§2, "for the whole
    /// row"). Counted per span, not per nanosecond: one thread that no record
    /// covers at all contributes exactly one.
    cpu_uncovered: u64 = 0,
    /// A5 only: scheduling records placing a declared thread on a CPU outside
    /// its assignment, or migrating it between CPUs inside the row (§2/B3).
    cpu_violations: u64 = 0,
    /// A5 only: health intervals across which a declared component's producer
    /// observed an unexpected error. Absence of observed errors is not health
    /// and is not counted here either way (ADR-0027).
    health_unhealthy: u64 = 0,
    /// B7 only: 1 when the admitted kernel is a vendor kernel that reached
    /// `present` through its reviewed backport/source audit rather than as an
    /// exact upstream build (section 6, B7). A note beside the admission, not
    /// a change to it.
    vendor_kernel_audited: u64 = 0,
};

/// A typed verifier is the only thing that can mark a key `present`.
pub const Verifier = struct {
    key: EvidenceKey,
    name: []const u8,
    version: u32,
    verify: *const fn (VerifyInput) VerifyOutcome,
    requires_context: bool = false,
    /// A registered diagnostic scaffold is not yet a positive verifier.
    admits_present: bool = true,
};

pub fn tokenValue(line: []const u8, key: []const u8) ?[]const u8 {
    var found: ?[]const u8 = null;
    var it = std.mem.tokenizeScalar(u8, line, ' ');
    while (it.next()) |tok| {
        if (tok.len > key.len and std.mem.startsWith(u8, tok, key) and tok[key.len] == ':') {
            if (found != null) return null; // duplicated fields are ambiguous
            found = tok[key.len + 1 ..];
        }
    }
    return found;
}

pub fn tokenInt(line: []const u8, key: []const u8) ?u64 {
    return std.fmt.parseInt(u64, tokenValue(line, key) orelse return null, 10) catch null;
}

fn tokenBool(line: []const u8, key: []const u8) ?bool {
    const value = tokenInt(line, key) orelse return null;
    return switch (value) {
        0 => false,
        1 => true,
        else => null,
    };
}

/// A8 checks the armed header's assigned payload-run-id, selected request
/// progress/status fields, and terminal aggregate accounting. Valid negative
/// observations remain present and carry counters for separate verdict reasons.
/// With drops, retained category counts are lower bounds on footer totals.
/// This does NOT replay payload bytes, prove request/connection identity
/// continuity or uniqueness, or validate the full timestamp/CPU/health trace.
/// Version 2 is absent; contradictory or missing checked fields are malformed.
pub fn verifyA8(input: VerifyInput) VerifyOutcome {
    var reader = input.artifact.open() catch return .{ .state = .malformed };
    defer reader.close() catch {};
    const outcome = verifyA8Reader(input, &reader);
    reader.close() catch return .{ .state = .malformed };
    return outcome;
}

fn verifyA8Reader(input: VerifyInput, reader: *artifact_reader.Reader) VerifyOutcome {
    var lines: artifact_reader.Lines = .{ .reader = reader };
    var header_buffer: [65536]u8 = undefined;
    const header = (lines.next(&header_buffer) catch return .{ .state = .malformed }) orelse return .{ .state = .malformed };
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
    var footer_buffer: [65536]u8 = undefined;
    var footer: []const u8 = &.{};
    while (true) {
        const line = (lines.next(&footer_buffer) catch return .{ .state = .malformed }) orelse break;
        if (footer.len != 0) return .{ .state = .malformed };
        if (std.mem.startsWith(u8, line, "rr-request-summary ")) footer = line;
    }
    if (footer.len == 0) return .{ .state = .malformed };
    reader.close() catch return .{ .state = .malformed };
    reader.* = input.artifact.open() catch return .{ .state = .malformed };
    lines = .{ .reader = reader };
    const footer_armed = tokenValue(footer, "verification-armed") orelse return .{ .state = .malformed };
    if (!std.mem.eql(u8, footer_armed, "1")) return .{ .state = .malformed };

    const listed = tokenInt(header, "listed") orelse return .{ .state = .malformed };
    const request_size = tokenInt(header, "size") orelse return .{ .state = .malformed };
    const header_dropped = tokenInt(header, "dropped") orelse return .{ .state = .malformed };
    const started = tokenInt(footer, "started") orelse return .{ .state = .malformed };
    const recorded = tokenInt(footer, "recorded") orelse return .{ .state = .malformed };
    const dropped = tokenInt(footer, "dropped") orelse return .{ .state = .malformed };
    const completed = tokenInt(footer, "completed") orelse return .{ .state = .malformed };
    const failed = tokenInt(footer, "failed") orelse return .{ .state = .malformed };
    const outstanding = tokenInt(footer, "outstanding") orelse return .{ .state = .malformed };
    const setup_attempted = tokenInt(footer, "setup-attempted") orelse return .{ .state = .malformed };
    const setup_ready = tokenInt(footer, "setup-ready") orelse return .{ .state = .malformed };
    const setup_failed = tokenInt(footer, "setup-failed") orelse return .{ .state = .malformed };
    const setup_outstanding = tokenInt(footer, "setup-outstanding") orelse return .{ .state = .malformed };
    const verified = tokenInt(footer, "verified") orelse return .{ .state = .malformed };
    const failures = tokenInt(footer, "integrity-failures") orelse return .{ .state = .malformed };
    const mismatches = tokenInt(footer, "mismatch") orelse return .{ .state = .malformed };
    const truncated = tokenInt(footer, "truncated") orelse return .{ .state = .malformed };
    const excess = tokenInt(footer, "excess") orelse return .{ .state = .malformed };
    const loss_free = tokenBool(footer, "loss-free") orelse return .{ .state = .malformed };
    const deadline_incomplete = tokenInt(footer, "deadline-incomplete") orelse return .{ .state = .malformed };
    const drain = tokenValue(footer, "deadline-drain") orelse return .{ .state = .malformed };
    if (!std.mem.eql(u8, drain, if (deadline_incomplete == 0) "complete" else "incomplete")) return .{ .state = .malformed };
    if (loss_free != (dropped == 0) or header_dropped != dropped or listed != recorded) return .{ .state = .malformed };
    if ((std.math.add(u64, recorded, dropped) catch return .{ .state = .malformed }) != started) return .{ .state = .malformed };
    if ((tokenInt(footer, "active") orelse return .{ .state = .malformed }) != 0) return .{ .state = .malformed };
    const terminal_count = std.math.add(u64, std.math.add(u64, completed, failed) catch return .{ .state = .malformed }, outstanding) catch return .{ .state = .malformed };
    if (terminal_count != started or deadline_incomplete > outstanding) return .{ .state = .malformed };
    const setup_total = std.math.add(u64, std.math.add(u64, setup_ready, setup_failed) catch return .{ .state = .malformed }, setup_outstanding) catch return .{ .state = .malformed };
    if (setup_attempted != setup_total or verified != completed) return .{ .state = .malformed };
    const integrity_total = std.math.add(u64, std.math.add(u64, mismatches, truncated) catch return .{ .state = .malformed }, excess) catch return .{ .state = .malformed };
    if (integrity_total != failures or failures > failed) return .{ .state = .malformed };

    // Retained rows must reconcile with the footer. Lost rows cannot be
    // reconstructed; their explicit deficit invalidates evidence in assessWith.
    var row_count: u64 = 0;
    var completed_rows: u64 = 0;
    var mismatch_rows: u64 = 0;
    var truncated_rows: u64 = 0;
    var excess_rows: u64 = 0;
    var nonintegrity_rows: u64 = 0;
    var outstanding_rows: u64 = 0;
    var incomplete_rows: u64 = 0;
    var clipped_rows: u64 = 0;
    var deadline_violations: u64 = 0;
    var line_buffer: [65536]u8 = undefined;
    const repeated_header = (lines.next(&line_buffer) catch return .{ .state = .malformed }) orelse return .{ .state = .malformed };
    if (!std.mem.eql(u8, repeated_header, header)) return .{ .state = .malformed };
    while (true) {
        const line = (lines.next(&line_buffer) catch return .{ .state = .malformed }) orelse return .{ .state = .malformed };
        if (std.mem.startsWith(u8, line, "rr-request-summary ")) {
            if (!std.mem.eql(u8, line, footer)) return .{ .state = .malformed };
            if ((lines.next(&line_buffer) catch return .{ .state = .malformed }) != null) return .{ .state = .malformed };
            break;
        }
        if (line.len == 0) continue;
        if (!std.mem.startsWith(u8, line, "rr-request ")) return .{ .state = .malformed };
        // Require the exported identity and timing fields without claiming
        // sequence continuity or full interval/CPU attribution.
        inline for (.{ "id", "generation", "sequence" }) |field| {
            if ((tokenInt(line, field) orelse return .{ .state = .malformed }) == 0) return .{ .state = .malformed };
        }
        inline for (.{ "generator", "backend", "conn", "start", "complete", "observed", "latency", "measurement", "request-deadline" }) |field| {
            _ = tokenInt(line, field) orelse return .{ .state = .malformed };
        }
        inline for (.{ "first", "latency-lower-bound" }) |field| {
            _ = tokenBool(line, field) orelse return .{ .state = .malformed };
        }
        inline for (.{ "generator-cpu-start", "generator-cpu-end" }) |field| {
            _ = std.fmt.parseInt(i32, tokenValue(line, field) orelse return .{ .state = .malformed }, 10) catch return .{ .state = .malformed };
        }
        inline for (.{ "generator-health", "proxy-health", "backend-health", "collector-health" }) |field| {
            if (!std.mem.eql(u8, tokenValue(line, field) orelse return .{ .state = .malformed }, "unobserved")) return .{ .state = .malformed };
        }
        const status = tokenValue(line, "status") orelse return .{ .state = .malformed };
        const row_outstanding = tokenBool(line, "outstanding") orelse return .{ .state = .malformed };
        const clipped = tokenBool(line, "clipped") orelse return .{ .state = .malformed };
        const reached = tokenBool(line, "deadline-reached") orelse return .{ .state = .malformed };
        const violation = tokenBool(line, "deadline-violation") orelse return .{ .state = .malformed };
        if (row_outstanding != std.mem.eql(u8, status, "outstanding") or (row_outstanding and !clipped)) return .{ .state = .malformed };
        clipped_rows += @intFromBool(clipped);
        deadline_violations += @intFromBool(violation and std.mem.eql(u8, status, "completed"));
        incomplete_rows += @intFromBool(row_outstanding and !reached);
        const failure_kind = tokenValue(line, "error-kind") orelse return .{ .state = .malformed };
        _ = std.fmt.parseInt(i32, tokenValue(line, "error-code") orelse return .{ .state = .malformed }, 10) catch return .{ .state = .malformed };
        const sent = tokenInt(line, "sent") orelse return .{ .state = .malformed };
        const received = tokenInt(line, "received") orelse return .{ .state = .malformed };
        const row_verified = tokenInt(line, "verified") orelse return .{ .state = .malformed };
        const excess_bytes = tokenInt(line, "excess-bytes") orelse return .{ .state = .malformed };
        const integrity = tokenValue(line, "integrity") orelse return .{ .state = .malformed };
        if (std.mem.eql(u8, integrity, "verified")) {
            if (!std.mem.eql(u8, failure_kind, "none") or !std.mem.eql(u8, status, "completed") or sent != request_size or received != request_size or row_verified != request_size or excess_bytes != 0) return .{ .state = .malformed };
            if (!std.mem.eql(u8, tokenValue(line, "mismatch") orelse return .{ .state = .malformed }, "none")) return .{ .state = .malformed };
            completed_rows += 1;
        } else if (std.mem.eql(u8, integrity, "mismatch")) {
            if (!std.mem.eql(u8, status, "error") or !std.mem.eql(u8, failure_kind, "payload_mismatch")) return .{ .state = .malformed };
            _ = tokenInt(line, "mismatch-offset") orelse return .{ .state = .malformed };
            _ = tokenInt(line, "mismatch-expected") orelse return .{ .state = .malformed };
            _ = tokenInt(line, "mismatch-actual") orelse return .{ .state = .malformed };
            mismatch_rows += 1;
        } else if (std.mem.eql(u8, integrity, "truncated")) {
            if (!std.mem.eql(u8, status, "error") or !std.mem.eql(u8, failure_kind, "peer_eof")) return .{ .state = .malformed };
            truncated_rows += 1;
        } else if (std.mem.eql(u8, integrity, "excess")) {
            if (!std.mem.eql(u8, status, "error") or !std.mem.eql(u8, failure_kind, "excess") or excess_bytes == 0) return .{ .state = .malformed };
            excess_rows += 1;
        } else if (std.mem.eql(u8, integrity, "incomplete")) {
            if (excess_bytes != 0 or !std.mem.eql(u8, tokenValue(line, "mismatch") orelse return .{ .state = .malformed }, "none")) return .{ .state = .malformed };
            if (row_outstanding) {
                if (!std.mem.eql(u8, failure_kind, "none")) return .{ .state = .malformed };
                outstanding_rows += 1;
            } else if (std.mem.eql(u8, status, "error")) {
                var transport = false;
                inline for (.{ "read", "write", "write_zero", "epoll" }) |kind| transport = transport or std.mem.eql(u8, failure_kind, kind);
                if (!transport) return .{ .state = .malformed };
                nonintegrity_rows += 1;
            } else return .{ .state = .malformed };
        } else return .{ .state = .malformed };
        if (sent < row_verified or received < row_verified) return .{ .state = .malformed };
        row_count += 1;
    }
    if (row_count != recorded) return .{ .state = .malformed };
    const retained = [_]u64{ completed_rows, mismatch_rows, truncated_rows, excess_rows, nonintegrity_rows, outstanding_rows };
    const totals = [_]u64{ completed, mismatches, truncated, excess, failed - failures, outstanding };
    for (retained, totals) |n, total| if (n > total or total - n > dropped) return .{ .state = .malformed };
    if (incomplete_rows > deadline_incomplete or deadline_incomplete - incomplete_rows > outstanding - outstanding_rows) return .{ .state = .malformed };
    return .{ .state = .present, .integrity_failures = failures, .dropped = dropped, .nonintegrity_failures = failed - failures, .outstanding = outstanding, .setup_failed = setup_failed, .setup_outstanding = setup_outstanding, .deadline_incomplete = deadline_incomplete, .clipped = clipped_rows, .deadline_violations = deadline_violations };
}

/// Fixed production registry. Registration alone is not admission: a verifier
/// that cannot establish its contract returns `unverifiable` with its gap.
/// A3 version 2 replays the paired FIN/EOF wire behind the retained
/// actor-to-observed-binary binding; version 1 was the descriptor-only
/// scaffold and admitted nothing, so the two are never conflated. A1 and A4
/// replay the proxy's own worker trace behind the same binding
/// (`validation_trace.zig`); one artifact serves both under separate
/// verifiers, neither of which inherits the other's admission. A6 replays the
/// collector's durable archive of the same producer's publication, which is
/// the history that survives a hard stop (`validation_live.zig`).
///
/// A2 is registered with `admits_present = false`, and that is a statement
/// about the evidence rather than about the verifier. `validation_a2.zig` is
/// not a scaffold: it replays the kernel accounting attempt's own hash chain
/// and classification and rejects a contradictory one on its own evidence.
/// But §3 makes every charged-page total conditional on a version-matched
/// account/release probe, and `bench/kernel/` publishes `live_qualified:
/// false` and `acceptance: "not-established"` on every terminal it can write,
/// so the verifier can never reach `present`. Recording that here is what
/// stops a forged result from citing its name and version to authorize one.
///
/// B6 is registered the same way and for a parallel reason.
/// `validation_b6.zig` replays the creator-thread attestation chain: the
/// owned-startup transcript, the live user-namespace handle read inside the
/// setup stop, the signed reference's own structure and its binding to that
/// exact task incarnation, and the topology digest the reference hashes. But
/// §6's third leg is an *independently authenticated* host reference, and
/// `host_reference.py` never retains the operator-provisioned key -- retaining
/// it would let any holder of the row forge the attestation -- so no analyzer
/// re-reading the frozen inventory has a trust path to the signature. The
/// chain is therefore refused with `authentication_gap` after everything else
/// has passed, and `present` is unreachable.
///
/// B7 has no reviewed production kernel anchor yet. Its verifier still runs
/// and reports its specific refusal, but persisted results must not claim
/// `present` merely by naming it: verifyResult does not replay artifacts.
/// Keep this independent guard false until kernel qualification is reviewed.
/// assessWith only replaces a returned positive when this flag is false;
/// existing refusals and their gap classes are preserved.
pub const production_verifiers = [_]Verifier{
    .{ .key = .a8_payload_verification, .name = "a8.payload_verification", .version = 1, .verify = &verifyA8 },
    .{ .key = .a3_fin_eof, .name = "a3.fin_eof", .version = 2, .verify = &@import("validation_fin.zig").verify, .requires_context = true },
    .{ .key = .a1_opcode_identity, .name = "a1.opcode_identity", .version = 1, .verify = &@import("validation_trace.zig").verifyOpcodeIdentity, .requires_context = true },
    .{ .key = .a4_transition_refcount, .name = "a4.transition_refcount", .version = 1, .verify = &@import("validation_trace.zig").verifyTransitionRefcount, .requires_context = true },
    .{ .key = .a6_hardstop_history, .name = "a6.hardstop_history", .version = 1, .verify = &@import("validation_live.zig").verify, .requires_context = true },
    .{ .key = .a5_cpu_attribution, .name = "a5.cpu_attribution", .version = 1, .verify = &@import("validation_a5.zig").verifyCpuAttribution, .requires_context = true },
    .{ .key = .a5_component_health, .name = "a5.component_health", .version = 1, .verify = &@import("validation_a5.zig").verifyComponentHealth, .requires_context = true },
    .{ .key = .a2_charged_pages, .name = "a2.charged_pages", .version = 1, .verify = &@import("validation_a2.zig").verify, .requires_context = true, .admits_present = false },
    .{ .key = .b6_creator_attestation, .name = "b6.creator_attestation", .version = 1, .verify = &@import("validation_b6.zig").verify, .requires_context = true, .admits_present = false },
    .{ .key = .b7_kernel_source_identity, .name = "b7.kernel_source_identity", .version = 1, .verify = &@import("validation_b7.zig").verify, .requires_context = true, .admits_present = false },
};

fn findVerifier(verifiers: []const Verifier, key: EvidenceKey) ?Verifier {
    for (verifiers) |v| if (v.key == key) return v;
    return null;
}

fn absentReason(req: EvidenceRequirement) Reason {
    const key = req.key;
    const subject = req.subject_actor_id;
    return switch (key) {
        .a8_payload_verification => reason(.harness_verifier_not_armed, .{ .evidence_key = key, .actor_id = subject }),
        .a3_fin_eof => reason(.harness_verifier_not_armed, .{ .evidence_key = key, .actor_id = subject }),
        .a5_cpu_attribution => reason(.harness_collector_not_armed, .{ .collector = "a5.attributed_collector", .evidence_key = key, .actor_id = subject }),
        .a5_component_health => reason(.harness_collector_not_armed, .{ .collector = "a5.component_health", .evidence_key = key, .actor_id = subject }),
        .a6_hardstop_history => reason(.harness_collector_not_armed, .{ .collector = "a6.live_capture", .evidence_key = key, .actor_id = subject }),
        // A1 and A4 have typed verifiers; their artifact is still absent when
        // the proxy was not built with the bounded evidence fixture, which is
        // a different cause from an unimplemented verifier.
        .a1_opcode_identity, .a4_transition_refcount => reason(.harness_evidence_not_armed, .{ .evidence_key = key, .actor_id = subject }),
        .a2_charged_pages => reason(.arming_probe_unavailable, .{ .evidence_key = key, .actor_id = subject }),
        .b6_creator_attestation => reason(.provenance_creator_attestation_unavailable, .{ .evidence_key = key, .actor_id = subject }),
        .b7_kernel_source_identity => reason(.provenance_kernel_source_identity_unavailable, .{ .evidence_key = key, .actor_id = subject }),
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

fn assignedFor(manifest: Manifest, actor_id: []const u8, kind: IdentityKind) ?[]const u8 {
    for (manifest.assigned_identities) |id| if (id.kind == kind and std.mem.eql(u8, id.actor_id, actor_id)) return id.value;
    return null;
}

fn assessWith(
    allocator: std.mem.Allocator,
    manifest: Manifest,
    artifacts: []const ArtifactInput,
    verifiers: []const Verifier,
    context: ?*const AttemptContext,
) !Completeness {
    var entries: std.ArrayList(EvidenceEntry) = .empty;
    errdefer entries.deinit(allocator);
    var reasons: std.ArrayList(Reason) = .empty;
    errdefer reasons.deinit(allocator);
    for (manifest.row_spec.required_evidence, 0..) |req, i| {
        for (manifest.row_spec.required_evidence[0..i]) |prior| {
            if (prior.key == req.key and std.mem.eql(u8, prior.subject_actor_id, req.subject_actor_id) and std.mem.eql(u8, prior.producer_actor_id, req.producer_actor_id)) return error.DuplicateRequirement;
        }
        const key = req.key;
        const subject = req.subject_actor_id;
        const producer = req.producer_actor_id;
        // candidates: artifacts from the expected producer declaring this key
        var candidate: ?ArtifactInput = null;
        var count: u64 = 0;
        for (artifacts) |a| if (a.ref.supports(key) and std.mem.eql(u8, a.ref.producer_actor_id, producer)) {
            var supports_subject = false;
            for (a.ref.subject_actor_ids) |artifact_subject| supports_subject = supports_subject or std.mem.eql(u8, artifact_subject, subject);
            if (supports_subject) {
                count += 1;
                candidate = a;
            }
        };
        if (count > 1) {
            try entries.append(allocator, .{ .key = key, .subject_actor_id = subject, .producer_actor_id = producer, .state = .ambiguous, .verifier = null, .verifier_version = null, .artifact = null });
            try reasons.append(allocator, reason(.evidence_ambiguous_artifacts, .{ .evidence_key = key, .actor_id = subject, .count = count }));
            continue;
        }
        const artifact = candidate orelse {
            try entries.append(allocator, .{ .key = key, .subject_actor_id = subject, .producer_actor_id = producer, .state = .absent, .verifier = null, .verifier_version = null, .artifact = null });
            try reasons.append(allocator, absentReason(req));
            continue;
        };
        if (key.timingDependent() and artifact.ref.clock_domain != .monotonic) {
            try entries.append(allocator, .{ .key = key, .subject_actor_id = subject, .producer_actor_id = producer, .state = .unverifiable, .verifier = null, .verifier_version = null, .artifact = artifact.ref.path });
            try reasons.append(allocator, reason(.provenance_clock_domain_mismatch, .{ .evidence_key = key, .actor_id = subject, .artifact = artifact.ref.path, .actual = @tagName(artifact.ref.clock_domain) }));
            continue;
        }
        const verifier = findVerifier(verifiers, key) orelse {
            try entries.append(allocator, .{ .key = key, .subject_actor_id = subject, .producer_actor_id = producer, .state = .unverifiable, .verifier = null, .verifier_version = null, .artifact = artifact.ref.path });
            try reasons.append(allocator, reason(.evidence_no_typed_verifier, .{ .evidence_key = key, .actor_id = subject, .artifact = artifact.ref.path }));
            continue;
        };
        var outcome: VerifyOutcome = if (verifier.requires_context and context == null)
            .{ .state = .unverifiable, .admission_gap = context_gap }
        else
            verifier.verify(.{ .key = key, .subject_actor_id = subject, .artifact = artifact, .assigned_identity = if (key == .a8_payload_verification) assignedFor(manifest, subject, .payload_run_id) else null, .context = context });
        if (outcome.state == .present and !verifier.admits_present) outcome = .{ .state = .unverifiable, .admission_gap = unimplemented_positive_gap };
        try entries.append(allocator, .{ .key = key, .subject_actor_id = subject, .producer_actor_id = producer, .state = outcome.state, .verifier = verifier.name, .verifier_version = verifier.version, .artifact = artifact.ref.path });
        switch (outcome.state) {
            .present => {
                if (outcome.fin_failures != 0) try reasons.append(allocator, reason(.gate_fin_streams_not_byte_perfect, .{ .evidence_key = key, .actor_id = subject, .artifact = artifact.ref.path, .count = outcome.fin_failures }));
                if (outcome.integrity_failures) |n| if (n != 0) try reasons.append(allocator, reason(.gate_corrupt_bytes, .{ .evidence_key = key, .actor_id = subject, .artifact = artifact.ref.path, .count = n }));
                const observations = .{
                    .{ outcome.dropped, ReasonCode.evidence_dropped_samples, "dropped" },
                    .{ outcome.nonintegrity_failures, ReasonCode.evidence_generator_failure, "nonintegrity-failures" },
                    .{ outcome.nonintegrity_failures, ReasonCode.evidence_cpu_attribution_missing, "nonintegrity-failures" },
                    .{ outcome.outstanding, ReasonCode.evidence_clipped_sample, "outstanding" },
                    .{ outcome.setup_failed, ReasonCode.evidence_generator_failure, "setup-failed" },
                    .{ outcome.setup_outstanding, ReasonCode.evidence_generator_failure, "setup-outstanding" },
                    .{ outcome.deadline_incomplete, ReasonCode.evidence_generator_failure, "deadline-incomplete" },
                    .{ outcome.clipped, ReasonCode.evidence_clipped_sample, "clipped" },
                    // A8 has no interval attribution verifier. A late outcome
                    // alone cannot establish an attributed product failure.
                    .{ outcome.deadline_violations, ReasonCode.evidence_cpu_attribution_missing, "deadline-violation" },
                    .{ outcome.generator_failures, ReasonCode.evidence_generator_failure, "producer-failure" },
                    // The row measured a different opcode cell than the one
                    // its specification declares, or ran without the
                    // configuration it required: §4's B4 amendment classes a
                    // precommitted value that was not in effect `invalid`.
                    .{ outcome.opcode_violations, ReasonCode.harness_required_config_wrong, "opcode-identity" },
                    .{ outcome.config_violations, ReasonCode.harness_required_config_wrong, "config.zerocopy" },
                    .{ outcome.uncorrelated_cancels, ReasonCode.evidence_malformed, "uncorrelated-cancels" },
                    // §2's whole-row obligation and §5's health statement.
                    // Both are `invalid`-class in §8: an incomplete per-thread
                    // attribution or a migration invalidates the row, and an
                    // observed component error is a counter failure. Missing
                    // health evidence is not here -- it is `unestablished` and
                    // the verifier refuses to admit rather than admitting a
                    // negative count (ADR-0027).
                    .{ outcome.cpu_uncovered, ReasonCode.evidence_cpu_attribution_missing, "cpu-coverage-missing" },
                    .{ outcome.cpu_violations, ReasonCode.evidence_cpu_migration, "row-cpu-violation" },
                    .{ outcome.health_unhealthy, ReasonCode.evidence_health_counter_failure, "component-unhealthy" },
                    // Section 6, B7: a vendor kernel admitted through its
                    // reviewed audit is admitted, and the note says how. It is
                    // note-class and moves no verdict.
                    .{ outcome.vendor_kernel_audited, ReasonCode.note_vendor_kernel_audited, "source_mode" },
                };
                inline for (observations) |observation| if (observation[0] != 0) try reasons.append(allocator, reason(observation[1], .{ .evidence_key = key, .actor_id = subject, .artifact = artifact.ref.path, .field = observation[2], .count = observation[0] }));
            },
            .absent => try reasons.append(allocator, absentReason(req)),
            .ambiguous => try reasons.append(allocator, reason(.evidence_ambiguous_artifacts, .{ .evidence_key = key, .actor_id = subject, .artifact = artifact.ref.path })),
            .malformed => try reasons.append(allocator, reason(.evidence_malformed, .{ .evidence_key = key, .actor_id = subject, .artifact = artifact.ref.path })),
            .mismatched => try reasons.append(allocator, reason(.provenance_actor_identity_mismatch, .{ .evidence_key = key, .actor_id = subject, .artifact = artifact.ref.path })),
            // A registered verifier refused. Its own class decides what the
            // refusal reports: `evidence.no_typed_verifier` would name
            // something this verifier did not measure, and would class §3's
            // unarmed probe, §6's broken attestation chain and ADR-0027's
            // uncovered health `invalid` where all three say `unestablished`.
            // A refusal that states no gap is the analyzer failing to say what
            // it refused, which stays the analyzer-defect code.
            .unverifiable => {
                const gap = outcome.admission_gap orelse {
                    try reasons.append(allocator, reason(.evidence_no_typed_verifier, .{ .evidence_key = key, .actor_id = subject, .artifact = artifact.ref.path }));
                    continue;
                };
                try reasons.append(allocator, reason(refusalCode(gap.class), .{ .evidence_key = key, .actor_id = subject, .artifact = artifact.ref.path, .actual = gap.text, .field = if (gap.class == .row_spec_incoherent) "row_spec.required_evidence" else null }));
            },
        }
    }
    return .{ .entries = try entries.toOwnedSlice(allocator), .reasons = try reasons.toOwnedSlice(allocator) };
}

/// Production completeness: the fixed `production_verifiers` only.
pub fn assess(allocator: std.mem.Allocator, manifest: Manifest, artifacts: []const ArtifactInput) !Completeness {
    return assessWith(allocator, manifest, artifacts, &production_verifiers, null);
}

/// Test-only injection of mock verifiers to exercise the generic machinery
/// for reserved keys. Referencing it outside a test build is a compile error.
pub fn assessForTest(allocator: std.mem.Allocator, manifest: Manifest, artifacts: []const ArtifactInput, verifiers: []const Verifier) !Completeness {
    comptime if (!builtin.is_test) @compileError("assessForTest is test-only");
    return assessWith(allocator, manifest, artifacts, verifiers, null);
}

// ---------------------------------------------------------------------------
// result artifact and classifier
// ---------------------------------------------------------------------------

pub const Analyzer = struct { name: []const u8, version: u32, source_commit: CommitHex };

pub const ResultInputs = struct {
    run_sha256: Sha256Hex,
    manifest_sha256: Sha256Hex,
    arming_sha256: ?Sha256Hex,
    milestones_sha256: Sha256Hex,
    raw_artifacts: []const ArtifactRef,
};

pub const ResultCorrection = struct { defect: []const u8, correction: []const u8 };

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
    correction_reason: ?ResultCorrection = null,
};

pub fn verifyResult(result: Result) !void {
    if (result.correction_reason) |correction| {
        if (std.mem.trim(u8, correction.defect, " \t\r\n\x0b\x0c").len == 0 or std.mem.trim(u8, correction.correction, " \t\r\n\x0b\x0c").len == 0) return error.MissingCorrectionReason;
    } else if (result.supersedes_result != null) return error.MissingCorrectionReason;
    if (!std.mem.eql(u8, result.schema, SCHEMA_RESULT)) return error.WrongSchema;
    if (result.schema_version != SCHEMA_VERSION) return error.UnsupportedSchemaVersion;
    if (result.reason_registry_version != REASON_REGISTRY_VERSION) return error.UnsupportedReasonRegistry;
    if (!std.mem.eql(u8, result.product_decision, PRODUCT_DECISION)) return error.ProductDecisionForbidden;
    if (!std.mem.eql(u8, result.analyzer.name, ANALYZER_NAME) or result.analyzer.version == 0) return error.UnknownAnalyzer;
    if (result.scope.len != SCOPE.len) return error.ScopeMismatch;
    for (result.scope, SCOPE) |a, b| if (!std.mem.eql(u8, a, b)) return error.ScopeMismatch;
    for (result.reasons) |r| if (r.status_class != r.code.statusClass()) return error.ReasonClassForged;
    if (result.classification != classify(result.reasons)) return error.ClassificationInconsistent;
    for (result.evidence) |e| if (e.state == .present) {
        const verifier = findVerifier(&production_verifiers, e.key) orelse return error.ReservedEvidenceMarkedPresent;
        if (e.verifier == null or !std.mem.eql(u8, e.verifier.?, verifier.name) or e.verifier_version != verifier.version) return error.PresentWithoutProductionVerifier;
        if (!verifier.admits_present) return error.ReservedEvidenceMarkedPresent;
    };
}

pub const ClassifyInput = struct {
    run: Run,
    run_bytes: []const u8,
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
    correction_reason: ?ResultCorrection = null,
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

// ---------------------------------------------------------------------------
// proxy invocation identity (provenance reconciliation, not evidence)
// ---------------------------------------------------------------------------

pub const PROCESS_SCHEMA = "zl4-process-provenance";
pub const PROCESS_VERSION: u32 = 1;

/// Identity-bearing prefix of the existing
/// `src/evidence.zig::ProcessProvenance` schema. Unknown fields are accepted
/// because the producer owns the rest of that larger schema; these typed
/// fields are the complete identity contract reconciled by A7.
pub const ProcessIdentity = struct {
    schema: []const u8,
    version: u32,
    run_id: ?[16]u8 = null,
    run_id_errno: ?u16 = null,
    run_id_error: ?[]const u8 = null,
};

pub const ProcessIdentityOutcome = union(enum) { observed: RunIdHex, unavailable, malformed };

/// Parse the existing proxy `process.json` identity and return it as hex.
/// This is provenance reconciliation only.
pub fn parseProcessIdentity(allocator: std.mem.Allocator, bytes: []const u8) ProcessIdentityOutcome {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const p = std.json.parseFromSliceLeaky(ProcessIdentity, arena.allocator(), bytes, .{ .ignore_unknown_fields = true }) catch return .malformed;
    if (!std.mem.eql(u8, p.schema, PROCESS_SCHEMA) or p.version != PROCESS_VERSION) return .malformed;
    if (p.run_id) |id| {
        if (p.run_id_errno != null or p.run_id_error != null) return .malformed;
        return .{ .observed = RunIdHex.fromBytes(&id) };
    }
    return .unavailable;
}

fn appendProxyIdentityChecks(allocator: std.mem.Allocator, reasons: *std.ArrayList(Reason), arming: Arming, artifacts: []const ArtifactInput) !void {
    var proxies: u64 = 0;
    for (arming.actors) |actor| {
        if (!std.mem.eql(u8, actor.role, "proxy")) continue;
        proxies += 1;
        const identity = actor.identity orelse {
            try reasons.append(allocator, reason(.provenance_missing_field, .{ .actor_id = actor.actor_id, .path = "arming.actors.identity" }));
            continue;
        };
        if (identity.kind != .proxy_process_run_id or identity.origin != .observed) {
            try reasons.append(allocator, reason(.provenance_actor_identity_mismatch, .{ .actor_id = actor.actor_id, .field = "identity.kind_or_origin" }));
            continue;
        }
        var candidate: ?ArtifactInput = null;
        var count: u64 = 0;
        for (artifacts) |a| if (a.ref.role == .proxy_process_provenance and std.mem.eql(u8, a.ref.producer_actor_id, actor.actor_id)) {
            count += 1;
            candidate = a;
        };
        if (count > 1) {
            try reasons.append(allocator, reason(.evidence_ambiguous_artifacts, .{ .actor_id = actor.actor_id, .path = "process.json", .count = count }));
            continue;
        }
        const a = candidate orelse {
            try reasons.append(allocator, reason(.provenance_missing_field, .{ .actor_id = actor.actor_id, .path = "process.json" }));
            continue;
        };
        var buffer: [65536]u8 = undefined;
        const identity_result = blk: {
            var reader = a.open() catch break :blk ProcessIdentityOutcome.malformed;
            defer reader.close() catch {};
            const bytes = artifact_reader.bounded(&reader, &buffer) catch break :blk ProcessIdentityOutcome.malformed;
            break :blk parseProcessIdentity(allocator, bytes);
        };
        switch (identity_result) {
            .malformed => try reasons.append(allocator, reason(.evidence_malformed, .{ .actor_id = actor.actor_id, .artifact = a.ref.path })),
            .unavailable => try reasons.append(allocator, reason(.provenance_missing_field, .{ .actor_id = actor.actor_id, .path = "process.json.run_id", .artifact = a.ref.path })),
            .observed => |hex| if (!std.mem.eql(u8, hex.slice(), identity.value))
                try reasons.append(allocator, reason(.provenance_actor_identity_mismatch, .{ .actor_id = actor.actor_id, .artifact = a.ref.path, .expected = identity.value })),
        }
    }
    if (proxies != 1) try reasons.append(allocator, reason(.provenance_missing_field, .{ .path = "arming.actors.proxy", .count = proxies }));
}

fn appendCohortChecks(allocator: std.mem.Allocator, reasons: *std.ArrayList(Reason), run: Run, manifest: Manifest, arming: Arming) !void {
    for (arming.binaries) |b| {
        if (!b.source_commit.eql(run.cohort.source_commit)) try reasons.append(allocator, reason(.provenance_cohort_mismatch, .{ .field = "source_commit", .actor_id = b.role }));
        if (b.dirty != run.cohort.dirty) try reasons.append(allocator, reason(.provenance_cohort_mismatch, .{ .field = "dirty", .actor_id = b.role }));
        if (b.toolchain.firstDifference(run.cohort.toolchain)) |field| try reasons.append(allocator, reason(.provenance_cohort_mismatch, .{ .field = field, .actor_id = b.role }));
        var accepted: ?AcceptedBinary = null;
        if (b.kind == .proxy) {
            const slots = b.experimental_zc_slots orelse {
                try reasons.append(allocator, reason(.provenance_missing_field, .{ .path = CONTENDER_BUILD_DELTA, .actor_id = b.role }));
                continue;
            };
            if (slots != manifest.row_spec.contender.slots()) try reasons.append(allocator, reason(.provenance_cohort_mismatch, .{ .field = CONTENDER_BUILD_DELTA, .actor_id = b.role }));
            for (run.cohort.accepted_binaries) |declared| {
                if (declared.kind == .proxy and declared.experimental_zc_slots == slots and std.mem.eql(u8, declared.role, b.role)) accepted = declared;
            }
        } else {
            // Non-proxy binaries must not claim the proxy-only build delta.
            if (b.experimental_zc_slots != null) try reasons.append(allocator, reason(.provenance_cohort_mismatch, .{ .field = CONTENDER_BUILD_DELTA, .actor_id = b.role }));
            for (run.cohort.accepted_binaries) |declared| {
                if (declared.kind == b.kind and std.mem.eql(u8, declared.role, b.role)) accepted = declared;
            }
        }
        if (accepted) |declared| {
            if (!declared.sha256.eql(b.sha256)) try reasons.append(allocator, reason(.provenance_cohort_mismatch, .{ .field = "binary_sha256", .actor_id = b.role }));
        } else try reasons.append(allocator, reason(.provenance_cohort_mismatch, .{ .field = "accepted_binary", .actor_id = b.role }));
    }
    // The attempt observes exactly the cohort subset applicable to its row:
    // one proxy layout plus every non-proxy accepted binary.
    for (run.cohort.accepted_binaries) |declared| {
        if (declared.kind == .proxy and declared.experimental_zc_slots.? != manifest.row_spec.contender.slots()) continue;
        var count: u64 = 0;
        for (arming.binaries) |observed| {
            if (observed.kind != declared.kind or !std.mem.eql(u8, observed.role, declared.role)) continue;
            if (declared.kind == .proxy and observed.experimental_zc_slots != declared.experimental_zc_slots) continue;
            count += 1;
        }
        if (count != 1) try reasons.append(allocator, reason(.provenance_cohort_mismatch, .{ .field = if (count == 0) "binary_missing" else "binary_duplicate", .actor_id = declared.role, .count = count }));
    }
    if (arming.settle_s != manifest.row_spec.shape.settle_s) try reasons.append(allocator, reason(.harness_required_config_wrong, .{ .field = "settle_s" }));
    if (manifest.row_spec.shape.byte_verified_warmup_exchanges > 0 and !arming.warmup_byte_verified) try reasons.append(allocator, reason(.harness_verifier_not_armed, .{ .field = "warmup_byte_verified" }));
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
        if (identity.kind == .proxy_process_run_id and identity.origin != .observed) try reasons.append(allocator, reason(.provenance_actor_identity_mismatch, .{ .actor_id = actor.actor_id, .field = "identity.origin" }));
    };
    try appendExecutableChecks(allocator, reasons, arming);
}

/// The cohort says which images were accepted; only the per-actor binding says
/// which actor ran which. Missing, ambiguous or contradicted bindings are
/// recorded as such and never repaired from argv, role names or the count of
/// accepted binaries.
fn appendExecutableChecks(allocator: std.mem.Allocator, reasons: *std.ArrayList(Reason), arming: Arming) !void {
    for (arming.actors) |actor| {
        const collector = std.mem.eql(u8, actor.role, "collector");
        const observed = actor.executable orelse {
            // The collector runs the harness itself, which is not a cohort
            // binary: absence there is the truthful record, not a gap.
            if (!collector) try reasons.append(allocator, reason(.provenance_missing_field, .{ .actor_id = actor.actor_id, .path = "arming.actors.executable" }));
            continue;
        };
        if (collector) {
            try reasons.append(allocator, reason(.provenance_cohort_mismatch, .{ .actor_id = actor.actor_id, .field = "executable.collector_claims_cohort_binary" }));
            continue;
        }
        const pid = actor.pid orelse {
            try reasons.append(allocator, reason(.provenance_missing_field, .{ .actor_id = actor.actor_id, .path = "arming.actors.pid" }));
            continue;
        };
        var path_buffer: [32]u8 = undefined;
        const expected = observedExecutablePath(&path_buffer, pid) catch "";
        if (!std.mem.eql(u8, observed.observed_from, expected)) {
            try reasons.append(allocator, reason(.provenance_actor_identity_mismatch, .{ .actor_id = actor.actor_id, .field = "executable.observed_from", .actual = observed.observed_from }));
            continue;
        }
        var matches: u64 = 0;
        for (arming.binaries) |b| if (std.mem.eql(u8, b.role, observed.binary_role)) {
            matches += 1;
            if (b.kind != observed.kind) try reasons.append(allocator, reason(.provenance_cohort_mismatch, .{ .actor_id = actor.actor_id, .field = "executable.kind" }));
            if (!b.sha256.eql(observed.sha256)) try reasons.append(allocator, reason(.provenance_cohort_mismatch, .{ .actor_id = actor.actor_id, .field = "executable.sha256", .expected = b.sha256.slice(), .actual = observed.sha256.slice() }));
        };
        if (matches != 1) try reasons.append(allocator, reason(.provenance_cohort_mismatch, .{ .actor_id = actor.actor_id, .field = "executable.binary_role", .count = matches }));
    }
}

fn artifactRefEqual(a: ArtifactRef, b: ArtifactRef) bool {
    if (!std.mem.eql(u8, a.path, b.path) or a.bytes != b.bytes or !a.sha256.eql(b.sha256)) return false;
    if (!std.mem.eql(u8, a.producer_actor_id, b.producer_actor_id) or a.clock_domain != b.clock_domain or a.role != b.role) return false;
    if (a.subject_actor_ids.len != b.subject_actor_ids.len) return false;
    for (a.subject_actor_ids, b.subject_actor_ids) |x, y| if (!std.mem.eql(u8, x, y)) return false;
    if (a.evidence_keys.len != b.evidence_keys.len) return false;
    for (a.evidence_keys, b.evidence_keys) |x, y| if (x != y) return false;
    return true;
}

fn appendArtifactChecks(allocator: std.mem.Allocator, reasons: *std.ArrayList(Reason), input: ClassifyInput, collected: []const ArtifactRef) !void {
    for (input.artifacts, 0..) |a, i| {
        for (input.artifacts[0..i]) |prior| if (std.mem.eql(u8, prior.ref.path, a.ref.path)) {
            try reasons.append(allocator, reason(.evidence_malformed, .{ .artifact = a.ref.path, .actual = "duplicate offered artifact" }));
        };
        var listed: ?ArtifactRef = null;
        for (collected) |ref| if (std.mem.eql(u8, ref.path, a.ref.path)) {
            listed = ref;
            break;
        };
        const ref = listed orelse {
            try reasons.append(allocator, reason(.provenance_artifact_hash_mismatch, .{ .artifact = a.ref.path, .actual = "not listed at collected" }));
            continue;
        };
        var reader = try a.open();
        defer reader.close() catch {};
        const measured = try artifact_reader.digest(&reader);
        const actual = Sha256Hex.fromBytes(&measured.hash);
        if (!actual.eql(ref.sha256) or !actual.eql(a.ref.sha256) or measured.bytes != ref.bytes)
            try reasons.append(allocator, reason(.provenance_artifact_hash_mismatch, .{ .artifact = a.ref.path }));
        if (!artifactRefEqual(a.ref, ref))
            try reasons.append(allocator, reason(.evidence_malformed, .{ .artifact = a.ref.path, .actual = "artifact association differs from collected metadata" }));
        if (input.arming) |arming| {
            var timing_dependent = false;
            for (a.ref.evidence_keys) |key| timing_dependent = timing_dependent or key.timingDependent();
            if (a.boot_id) |boot| {
                if (!std.mem.eql(u8, boot, arming.host.boot_id)) try reasons.append(allocator, reason(.provenance_boot_id_mismatch, .{ .artifact = a.ref.path }));
            } else if (timing_dependent) try reasons.append(allocator, reason(.provenance_missing_field, .{ .artifact = a.ref.path, .path = "artifact.boot_id" }));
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

fn typedObjectMatchesBytes(allocator: std.mem.Allocator, value: anytype, bytes: []const u8) !bool {
    var writer: std.Io.Writer.Allocating = .init(allocator);
    defer writer.deinit();
    try writeJson(value, &writer.writer);
    return std.mem.eql(u8, writer.written(), bytes);
}

fn typedMilestonesMatchBytes(allocator: std.mem.Allocator, milestones: []const Milestone, bytes: []const u8) !bool {
    var writer: std.Io.Writer.Allocating = .init(allocator);
    defer writer.deinit();
    for (milestones) |milestone| try writeJson(milestone, &writer.writer);
    return std.mem.eql(u8, writer.written(), bytes);
}

/// Classify one terminal attempt. The typed values must serialize to exactly
/// the supplied stored bytes; callers cannot pair trusted objects with
/// unrelated hashes. Refuses attempts that have not reached `collected` or
/// `aborted`; the caller publishes the returned result atomically.
pub fn classifyAttempt(allocator: std.mem.Allocator, input: ClassifyInput) !Classified {
    if (!try typedObjectMatchesBytes(allocator, input.run, input.run_bytes)) return error.TypedBytesMismatch;
    if (!try typedObjectMatchesBytes(allocator, input.manifest, input.manifest_bytes)) return error.TypedBytesMismatch;
    if ((input.arming == null) != (input.arming_bytes == null)) return error.TypedBytesMismatch;
    if (input.arming) |arming| if (!try typedObjectMatchesBytes(allocator, arming, input.arming_bytes.?)) return error.TypedBytesMismatch;
    if (!try typedMilestonesMatchBytes(allocator, input.milestones, input.milestones_bytes)) return error.TypedBytesMismatch;
    try verifyRun(input.run);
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
    if (terminal == .aborted) {
        const last = input.milestones[input.milestones.len - 1];
        if (last.abort) |abort| {
            try extra.append(allocator, reason(abort.code, abort.detail));
        } else try extra.append(allocator, reason(.harness_milestone_sequence, .{ .field = "abort" }));
        try extra.append(allocator, reason(.note_attempt_aborted, .{ .path = last.detail }));
    }
    if (input.manifest.supersession) |s| try extra.append(allocator, reason(.note_supersedes_attempt, .{ .count = s.prior_attempt_no, .field = @tagName(s.correction_kind) }));

    var reached_armed = false;
    for (input.milestones) |m| reached_armed = reached_armed or m.milestone == .armed;
    if (input.arming) |arming| {
        if (!std.mem.eql(u8, arming.schema, SCHEMA_ARMING) or arming.schema_version != SCHEMA_VERSION)
            try extra.append(allocator, reason(.evidence_malformed, .{ .path = "arming.schema" }));
        for (arming.actors, 0..) |actor, i| {
            for (arming.actors[0..i]) |prior| if (std.mem.eql(u8, prior.actor_id, actor.actor_id)) {
                try extra.append(allocator, reason(.provenance_actor_identity_mismatch, .{ .actor_id = actor.actor_id, .field = "duplicate actor" }));
            };
        }
        if (!arming.attempt.eql(input.manifest.attempt)) try extra.append(allocator, reason(.provenance_actor_identity_mismatch, .{ .field = "arming.attempt" }));
        try appendCohortChecks(allocator, &extra, input.run, input.manifest, arming);
        if (terminal == .collected) try appendProxyIdentityChecks(allocator, &extra, arming, input.artifacts);
    } else if (reached_armed) try extra.append(allocator, reason(.harness_arming_missing, .{}));

    const collected: []const ArtifactRef = if (terminal == .collected) (input.milestones[input.milestones.len - 1].raw_artifacts orelse &.{}) else &.{};
    try appendArtifactChecks(allocator, &extra, input, collected);

    var completeness: Completeness = .{ .entries = &.{}, .reasons = &.{} };
    if (terminal == .collected) {
        var context_ok = input.arming != null and reached_armed;
        for (extra.items) |r| if (r.status_class != .note) {
            context_ok = false;
        };
        const context: ?AttemptContext = if (context_ok) .{
            .run = input.run,
            .manifest = input.manifest,
            .arming = input.arming.?,
            .milestones = input.milestones,
            .collected = collected,
            .artifacts = input.artifacts,
        } else null;
        completeness = try assessWith(allocator, input.manifest, input.artifacts, &production_verifiers, if (context) |*c| c else null);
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
            .run_sha256 = sha256Hex(input.run_bytes),
            .manifest_sha256 = sha256Hex(input.manifest_bytes),
            .arming_sha256 = if (input.arming_bytes) |b| sha256Hex(b) else null,
            .milestones_sha256 = sha256Hex(input.milestones_bytes),
            .raw_artifacts = collected,
        },
        .evidence = completeness.entries,
        .reasons = all,
        .classification = classify(all),
        .supersedes_result = input.supersedes_result,
        .correction_reason = input.correction_reason,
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

test {
    _ = @import("validation_fin_test.zig");
    _ = @import("validation_trace.zig");
    _ = @import("validation_live.zig");
}

// ---------------------------------------------------------------------------
// test fixtures
// ---------------------------------------------------------------------------

pub const fixtures = struct {
    pub const run_id = RunIdHex{ .bytes = "0123456789abcdef0123456789abcdef".* };
    pub const commit = CommitHex{ .bytes = "0ec60cace7729bf49dee97026b9da101f8fcf40f".* };
    pub const other_commit = CommitHex{ .bytes = "283f4890ac0d776ef9364296771c295218e1db69".* };
    pub const payload_run_id = "deadbeef000102030405060708090a0b";
    pub const payload_run_id_1 = "deadbeef000102030405060708090a0c";
    pub const proxy_run_id = "00112233445566778899aabbccddeeff";
    pub const boot_id = "5f1b6c2e-0000-4000-8000-000000000001";
    pub const order = [_]Contender{ .zc4, .zc8, .off4 };
    pub const order_round_1 = [_]Contender{ .zc8, .off4, .zc4 };
    pub const order_round_2 = [_]Contender{ .off4, .zc4, .zc8 };
    pub const order_off8 = [_]Contender{.off8};
    pub const order_zc8_off8 = [_]Contender{ .zc8, .off8 };
    pub const order_zc8_off8_alt = [_]Contender{ .off8, .zc8 };
    pub const lead_off8 = [_]LeadCount{.{ .contender = .off8, .rounds_led = 1 }};
    pub const lead_zc8_off8 = [_]LeadCount{ .{ .contender = .zc8, .rounds_led = 2 }, .{ .contender = .off8, .rounds_led = 1 } };
    pub const lead_allocation = [_]LeadCount{ .{ .contender = .zc4, .rounds_led = 1 }, .{ .contender = .zc8, .rounds_led = 1 }, .{ .contender = .off4, .rounds_led = 1 } };
    pub const required_a8 = [_]EvidenceRequirement{.{ .key = .a8_payload_verification, .subject_actor_id = "gen0", .producer_actor_id = "gen0" }};
    pub const required_a8_two = [_]EvidenceRequirement{ .{ .key = .a8_payload_verification, .subject_actor_id = "gen0", .producer_actor_id = "gen0" }, .{ .key = .a8_payload_verification, .subject_actor_id = "gen1", .producer_actor_id = "gen1" } };
    pub const tools = [_]ToolConstraint{.{ .role = "tracer", .name = "bpftrace", .version_constraint = ">=0.20" }};
    pub const a8_keys = [_]EvidenceKey{.a8_payload_verification};
    pub const no_keys = [_]EvidenceKey{};
    pub const subject_gen0 = [_][]const u8{"gen0"};
    pub const subject_gen1 = [_][]const u8{"gen1"};
    pub const subject_proxy = [_][]const u8{"proxy"};
    pub const subject_kernel = [_][]const u8{"kernel"};
    pub const base_options = [_][]const u8{ "-Devidence-events=65536", "-Devidence=true" };
    pub const proxy4_sha = Sha256Hex{ .bytes = "4444444444444444444444444444444444444444444444444444444444444444".* };
    pub const proxy8_sha = Sha256Hex{ .bytes = "8888888888888888888888888888888888888888888888888888888888888888".* };
    pub const bench_sha = Sha256Hex{ .bytes = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".* };
    pub const accepted_binaries = [_]AcceptedBinary{
        .{ .role = "proxy", .kind = .proxy, .sha256 = proxy4_sha, .experimental_zc_slots = 4 },
        .{ .role = "proxy", .kind = .proxy, .sha256 = proxy8_sha, .experimental_zc_slots = 8 },
        .{ .role = "bench", .kind = .bench, .sha256 = bench_sha, .experimental_zc_slots = null },
    };

    pub const toolchain: Toolchain = .{
        .zig_version = "0.16.0",
        .zig_binary_sha256 = .{ .bytes = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00".* },
        .target = "x86_64-linux-gnu",
        .optimize = .ReleaseFast,
        .evidence_events = 65536,
        .base_build_options = &base_options,
    };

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

    pub const rr16k: RrParams = .{ .size_bytes = 16384, .connections = 64, .generators = 1, .generator_actor_ids = &.{"gen0"}, .closed_loop = true, .think_time_us = 0, .reconnect = .as_needed, .rotate_connections_for_first_samples = true, .min_first_exchanges = 100, .min_steady_exchanges = 10_000, .per_request_deadline_ms = null };
    pub const victim64: RrParams = .{ .size_bytes = 64, .connections = 16, .generators = 2, .generator_actor_ids = &.{ "gen0", "gen1" }, .closed_loop = true, .think_time_us = 0, .reconnect = .as_needed, .rotate_connections_for_first_samples = true, .min_first_exchanges = 100, .min_steady_exchanges = 10_000, .per_request_deadline_ms = 100 };

    pub fn spec(contender: Contender, round: u8) RowSpec {
        var c = config;
        c.zerocopy = contender.zerocopy();
        return .{
            .family = .perf,
            .comparison = if (contender == .off8) .zc8_off8_two_way else .slot_three_way,
            .comparison_set = 1,
            .role = if (contender == .off8) .candidate else .candidate,
            .shape = .{ .workload = .{ .rr = rr16k }, .backend_listeners = 1, .fresh_proxy = true, .fresh_arena = true, .fresh_backends = true, .byte_verified_warmup_exchanges = 1, .warmup_s = 5, .settle_s = 5, .duration_s = 30, .harness_deadline_s = 60, .rotation = .partial },
            .contender = contender,
            .threshold_semantics = .shape_declared,
            .config = c,
            .placement = .{ .proxy_cpu = 0, .backend_cpu = 1, .generator_cpu = 2, .collector_cpu = 3 },
            .memlock = .{ .case = .provisioned, .soft_bytes = null, .hard_bytes = null, .expect_positive_refusal = false, .opcode = .send_zc },
            .kernel_cell = "v6.17",
            .schedule = .{ .round_index = round, .round_count = 3, .round_order = if (contender == .off8)
                (if (round == 1) &order_zc8_off8_alt else &order_zc8_off8)
            else switch (round) {
                0 => &order,
                1 => &order_round_1,
                else => &order_round_2,
            }, .lead_allocation = if (contender == .off8) &lead_zc8_off8 else &lead_allocation, .position_in_round = switch (contender) {
                .zc4 => if (round == 0) 0 else if (round == 1) 2 else 1,
                .zc8 => if (contender == .off8) 0 else if (round == 0) 1 else if (round == 1) 0 else 2,
                .off4 => if (round == 0) 2 else if (round == 1) 1 else 0,
                .off8 => if (round == 1) 0 else 1,
            }, .bracket_baseline = .off4 },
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
            .cohort = .{ .source_commit = commit, .dirty = false, .toolchain = toolchain, .accepted_binaries = &accepted_binaries },
            .kernel_cells = &cells,
            .rows = rows,
        };
    }

    pub const assigned = [_]ActorIdentity{
        .{ .actor_id = "gen0", .role = "generator", .kind = .payload_run_id, .origin = .assigned, .value = payload_run_id },
        .{ .actor_id = "gen1", .role = "generator", .kind = .payload_run_id, .origin = .assigned, .value = payload_run_id_1 },
    };

    pub fn manifest(row: RowEntry) Manifest {
        return .{
            .attempt = .{ .run_id = run_id, .row_id = row.row_id, .attempt_no = 1 },
            .row_ordinal = row.row_ordinal,
            .row_spec_sha256 = row.row_spec_sha256,
            .row_spec = row.row_spec,
            .supersession = null,
            .assigned_identities = if (rrParams(row.row_spec.shape.workload)) |rr| assigned[0..rr.generators] else &.{},
        };
    }

    pub const retry_causes = [_]ReasonCode{.harness_verifier_not_armed};
    pub fn supersession(prior: u32, classification: Classification, prior_aborted: bool, causes: []const ReasonCode) Supersession {
        return .{ .prior_attempt_no = prior, .prior_classification = classification, .prior_aborted = prior_aborted, .prior_reason_codes = causes, .correction_kind = .harness_repair, .correction = "re-armed the payload verifier" };
    }

    pub const argv = [_][]const u8{"zl4"};
    pub const proxy_identity: ActorIdentity = .{ .actor_id = "proxy", .role = "proxy", .kind = .proxy_process_run_id, .origin = .observed, .value = proxy_run_id };
    /// The four-slot contender's observed image; an eight-slot fixture binds
    /// its proxy actor explicitly rather than inheriting this one.
    pub const proxy_executable: ObservedExecutable = .{ .binary_role = "proxy", .kind = .proxy, .sha256 = proxy4_sha, .observed_from = "/proc/100/exe" };
    pub fn benchExecutable(comptime pid: u32) ObservedExecutable {
        return .{ .binary_role = "bench", .kind = .bench, .sha256 = bench_sha, .observed_from = std.fmt.comptimePrint("/proc/{d}/exe", .{pid}) };
    }
    pub const actors = [_]Actor{
        .{ .actor_id = "proxy", .role = "proxy", .pid = 100, .tids = &.{ 100, 101 }, .affinity_effective = "0", .argv = &argv, .identity = proxy_identity, .executable = proxy_executable },
        .{ .actor_id = "gen0", .role = "generator", .pid = 200, .tids = &.{200}, .affinity_effective = "2", .argv = &argv, .identity = assigned[0], .executable = benchExecutable(200) },
        .{ .actor_id = "gen1", .role = "generator", .pid = 201, .tids = &.{201}, .affinity_effective = "2", .argv = &argv, .identity = assigned[1], .executable = benchExecutable(201) },
    };

    /// A proxy contender binary plus a bench binary that carries no slot layout.
    pub fn binaries(slots: u8) [2]ObservedBinary {
        return .{
            .{ .role = "proxy", .kind = .proxy, .sha256 = if (slots == 4) proxy4_sha else proxy8_sha, .source_commit = commit, .dirty = false, .toolchain = toolchain, .experimental_zc_slots = slots },
            .{ .role = "bench", .kind = .bench, .sha256 = bench_sha, .source_commit = commit, .dirty = false, .toolchain = toolchain, .experimental_zc_slots = null },
        };
    }

    pub fn arming(m: Manifest, bins: []const ObservedBinary) Arming {
        return .{
            .attempt = m.attempt,
            .binaries = bins,
            .host = .{ .hostname = "bench", .boot_id = boot_id, .nproc = 8, .cpu_model = "x", .online_cpus = "0-7", .irq_housekeeping_placement = "4-7", .isolation_flags = null },
            .actors = &actors,
            .effective_config = m.row_spec.config,
            .warmup_byte_verified = true,
            .settle_s = m.row_spec.shape.settle_s,
            .clock = .{ .realtime_ns = 1_700_000_000_000_000_000, .monotonic_ns = 1_000, .boottime_ns = 2_000 },
        };
    }

    pub fn milestone(attempt: AttemptId, kind: MilestoneKind, seq: u32, raw: ?[]const ArtifactRef) Milestone {
        return .{ .attempt = attempt, .milestone = kind, .seq = seq, .monotonic_ns = 1_000 + @as(u64, seq), .realtime_ns = 1_700_000_000_000_000_000 + @as(u64, seq), .boottime_ns = 2_000 + @as(u64, seq), .detail = null, .raw_artifacts = raw, .abort = null };
    }

    pub fn aborted(attempt: AttemptId, seq: u32, code: ReasonCode, detail: ReasonDetail) Milestone {
        var m = milestone(attempt, .aborted, seq, null);
        m.abort = .{ .code = code, .detail = detail };
        return m;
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
    pub fn a8TextFor(comptime identity: []const u8, comptime failures: []const u8) []const u8 {
        const clean = comptime std.mem.eql(u8, failures, "0");
        return "rr-request-evidence version:3 generator:0 backend:0 pid:1 listed:1 dropped:0 size:16384 request-budget:1 run-cutoff:1 cpu-unknown:-1 first-start:handshake-readiness-observed deadline-policy:per-request " ++ HEALTH ++
            " verification-armed:1 payload-scheme:rr-identity-v1 payload-run-id:" ++ identity ++ " completion-rule:full-response-byte-verified stream-completeness:not-claimed\n" ++
            "rr-request id:1 generator:0 backend:0 conn:0 first:1 status:" ++ (if (clean) "completed" else "error") ++ " start:1 complete:2 observed:2 latency:1 measurement:1 request-deadline:3 deadline-reached:0 deadline-violation:0 clipped:0 outstanding:0 latency-lower-bound:0 error-kind:" ++ (if (clean) "none" else "payload_mismatch") ++ " error-code:0 generator-cpu-start:-1 generator-cpu-end:-1 " ++ HEALTH ++ " generation:1 sequence:1 sent:16384 received:16384 verified:" ++ (if (clean) "16384" else "0") ++ " integrity:" ++ (if (clean) "verified" else "mismatch") ++ " excess-bytes:0 " ++ (if (clean) "mismatch:none" else "mismatch-offset:0 mismatch-expected:1 mismatch-actual:2") ++ "\n" ++
            "rr-request-summary started:1 recorded:1 dropped:0 completed:" ++ (if (clean) "1" else "0") ++ " failed:" ++ (if (clean) "0" else "1") ++ " outstanding:0 active:0 setup-attempted:1 setup-ready:1 setup-failed:0 setup-outstanding:0 loss-free:1 deadline-incomplete:0 deadline-drain:complete generator-health:unobserved verification-armed:1 verified:" ++ (if (clean) "1" else "0") ++ " integrity-failures:" ++ failures ++ " mismatch:" ++ failures ++ " truncated:0 excess:0\n";
    }
    pub fn a8Text(comptime failures: []const u8) []const u8 {
        return a8TextFor(payload_run_id, failures);
    }
    pub const a8_v2 = "rr-request-evidence version:2 generator:0 backend:0 pid:1 listed:1 dropped:0 size:64 request-budget:1 run-cutoff:1 cpu-unknown:-1 first-start:handshake-readiness-observed deadline-policy:per-request " ++ HEALTH ++ "\nrr-request-summary started:1 recorded:1 dropped:0 completed:1 failed:0 outstanding:0 active:0 setup-attempted:1 setup-ready:1 setup-failed:0 setup-outstanding:0 loss-free:1 deadline-incomplete:0 deadline-drain:complete generator-health:unobserved\n";

    /// The proxy's `process.json` with its 16-byte run identity as the JSON
    /// array form `src/evidence.zig` emits for non-UTF-8 bytes.
    pub const process_json = "{\"schema\":\"zl4-process-provenance\",\"version\":1,\"run_id\":[0,17,34,51,68,85,102,119,136,153,170,187,204,221,238,255],\"run_id_errno\":null,\"run_id_error\":null,\"begin_ns\":1,\"end_ns\":null,\"memlock\":{\"units\":\"bytes\"}}\n";
    pub const process_json_other = "{\"schema\":\"zl4-process-provenance\",\"version\":1,\"run_id\":[1,17,34,51,68,85,102,119,136,153,170,187,204,221,238,255]}\n";
    pub const process_json_no_id = "{\"schema\":\"zl4-process-provenance\",\"version\":1,\"run_id\":null,\"run_id_errno\":38,\"run_id_error\":\"ENOSYS\"}\n";

    pub fn artifactFrom(path: []const u8, producer: []const u8, subjects: []const []const u8, content: []const u8, keys: []const EvidenceKey, domain: ClockDomain) ArtifactInput {
        return .{ .ref = .{ .path = path, .bytes = content.len, .sha256 = sha256Hex(content), .producer_actor_id = producer, .subject_actor_ids = subjects, .clock_domain = domain, .role = .evidence, .evidence_keys = keys }, .content = content };
    }
    pub fn artifact(content: []const u8, keys: []const EvidenceKey, domain: ClockDomain) ArtifactInput {
        return artifactFrom("raw/gen0.rr", "gen0", &subject_gen0, content, keys, domain);
    }
    pub fn processArtifact(content: []const u8) ArtifactInput {
        return .{ .ref = .{ .path = "raw/process.json", .bytes = content.len, .sha256 = sha256Hex(content), .producer_actor_id = "proxy", .subject_actor_ids = &.{"proxy"}, .clock_domain = .none, .role = .proxy_process_provenance, .evidence_keys = &no_keys }, .content = content };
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
    try t.expect(std.mem.indexOf(u8, ja, "\"workload\":{\"rr\":{\"size_bytes\":16384,\"connections\":64,\"generators\":1,\"generator_actor_ids\":[\"gen0\"],\"closed_loop\":true,\"think_time_us\":0,\"reconnect\":\"as_needed\",") != null);
    try t.expect(std.mem.indexOf(u8, ja, "\"so_sndbuf\":null") != null);
    try t.expect(std.mem.indexOf(u8, ja, "\"required_evidence\":[{\"key\":\"a8.payload_verification\",\"subject_actor_id\":\"gen0\",\"producer_actor_id\":\"gen0\"}]") != null);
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

test "row identity is injective over purpose, workload parameters, threshold, kernel cell, round and order" {
    const base = fixtures.spec(.zc4, 0);
    var variants: [14]RowSpec = undefined;
    for (&variants) |*v| v.* = base;
    variants[1].comparison = .zc_effect;
    variants[2].shape.workload.rr.connections = 65;
    variants[3].threshold_semantics = .variant_32k;
    variants[4].kernel_cell = "v6.12";
    variants[5].schedule.round_index = 1;
    const other = [_]Contender{ .off4, .zc4, .zc8 };
    variants[6].schedule.round_order = &other;
    variants[7].config.idle_timeout_s = 61;
    variants[8].shape.workload.rr.think_time_us = 100;
    variants[9].shape.workload = .{ .paced = .{ .size_bytes = 16384, .connections = 64, .exchanges_per_burst = 10, .inter_burst_interval_us = 1000, .burst_count = 1000, .rotate_connections_for_first_samples = true, .min_first_exchanges = 100, .min_total_exchanges = 10_000 } };
    variants[10].shape.workload = .{ .fin_slow_reader = .{ .request_bytes = 8 * 1024 * 1024, .initial_read_bytes = 128 * 1024, .pause_ms = 6000, .shutdown_write_required = true, .require_eof = true, .backend_half_close = true, .slow_readers = 10, .slow_reader_generators = 1 } };
    variants[11] = variants[10];
    variants[11].shape.workload.fin_slow_reader.pause_ms = 2001;
    variants[12].shape.workload = .{ .churn = .{ .active_slots = 16, .request_bytes = 4, .requests_per_connection = 1, .require_echo = true, .shutdown_write_required = true, .require_eof = true, .close = .fin, .min_completed_connections = 10_000 } };
    variants[13] = variants[12];
    variants[13].shape.workload.churn.require_eof = false;
    var digests: [variants.len]Sha256Hex = undefined;
    for (variants, 0..) |v, i| digests[i] = try rowSpecDigest(v);
    for (digests, 0..) |d, i| for (digests[i + 1 ..]) |e| try t.expect(!d.eql(e));
    // the slug is diagnostic: it collides where the identity does not
    var slug_a: [128]u8 = undefined;
    var slug_b: [128]u8 = undefined;
    try t.expectEqualStrings(rowSlug(variants[0], &slug_a), rowSlug(variants[2], &slug_b));
    try t.expectEqualStrings("perf.fin_slow_reader.zc4.v6.17.r0", rowSlug(variants[10], &slug_a));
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
    try t.expectEqualStrings("perf.rr.zc8.v6.17.r0", rows[1].row_slug);
    const run = fixtures.run(rows);
    try verifyRun(run);
    const dup = [_]RowSpec{ specs[0], specs[0] };
    try t.expectError(error.DuplicateRowSpec, declareRows(t.allocator, &dup, &slugs));
    var forged = rows[1];
    forged.row_spec.shape.workload.rr.connections = 1;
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

test "RR generator keys require exact A8 coverage in every reused workload" {
    const fin: FinSlowReaderParams = .{ .request_bytes = 8 * 1024 * 1024, .initial_read_bytes = 128 * 1024, .pause_ms = 6000, .shutdown_write_required = true, .require_eof = true, .backend_half_close = true, .slow_readers = 10, .slow_reader_generators = 1 };
    const mixed: MixedParams = .{ .slow_readers = fin, .victims = fixtures.victim64, .start_victims_after_all_readers_paused = true, .separate_backend_listeners = true };
    const workloads = [_]Workload{
        .{ .rr = fixtures.victim64 },
        .{ .mixed = mixed },
        .{ .exhaustion = .{ .arena_bytes = 16 * 1024 * 1024, .mixed = mixed, .occupancy_report_threshold_percent = 95, .deliberate_exhaustion_counter_is_failure = false } },
        .{ .rst = .{ .request_bytes = 64, .reset_after_bytes = 1, .victims = 10, .victim_window_s = 15, .background = fixtures.victim64 } },
        .{ .timeout = .{ .request_bytes = 64, .silent_for_s = 6, .expect_idle_reap = true, .victims = 10, .victim_window_s = 15, .background = fixtures.victim64 } },
        .{ .silent_peer = .{ .victims = 10, .hardstop_s = 15, .replacement_s = 30, .victim_window_s = 15, .background = fixtures.victim64 } },
        .{ .rollback = .{ .swap_at_s = 10, .byte_verify = true, .background = fixtures.victim64 } },
    };
    for (workloads) |workload| {
        var spec = fixtures.spec(.zc4, 0);
        spec.shape.workload = workload;
        spec.required_evidence = &fixtures.required_a8_two;
        try verifyRowSpec(spec);
        spec.required_evidence = &.{};
        try t.expectError(error.GeneratorRequirementMismatch, verifyRowSpec(spec));
        spec.required_evidence = &fixtures.required_a8;
        try t.expectError(error.GeneratorRequirementMismatch, verifyRowSpec(spec));
        var reqs = fixtures.required_a8_two;
        spec.required_evidence = &reqs;
        reqs[1].producer_actor_id = "gen0";
        try t.expectError(error.GeneratorRequirementMismatch, verifyRowSpec(spec));
        reqs[1] = .{ .key = .a8_payload_verification, .subject_actor_id = "extra", .producer_actor_id = "extra" };
        try t.expectError(error.GeneratorRequirementMismatch, verifyRowSpec(spec));
        reqs[1] = reqs[0];
        try t.expectError(error.DuplicateRequirement, verifyRowSpec(spec));
        const extra = fixtures.required_a8_two ++ [_]EvidenceRequirement{.{ .key = .a8_payload_verification, .subject_actor_id = "extra", .producer_actor_id = "extra" }};
        spec.required_evidence = &extra;
        try t.expectError(error.GeneratorRequirementMismatch, verifyRowSpec(spec));
    }
    var rr = fixtures.victim64;
    rr.generators = 1;
    try t.expectError(error.GeneratorCountMismatch, verifyRr(rr));
    rr.generators = 0;
    try t.expectError(error.InvalidWorkloadParameters, verifyRr(rr));
    rr = fixtures.victim64;
    rr.generator_actor_ids = &.{ "gen0", "gen0" };
    try t.expectError(error.DuplicateGeneratorActor, verifyRr(rr));
    rr.generator_actor_ids = &.{ "gen0", "" };
    try t.expectError(error.EmptyGeneratorActor, verifyRr(rr));
    rr.generator_actor_ids = &.{ "gen0", " \t\r\n" };
    try t.expectError(error.EmptyGeneratorActor, verifyRr(rr));
    var spec = fixtures.spec(.zc4, 0);
    const before = try rowSpecDigest(spec);
    spec.shape.workload.rr.generator_actor_ids = &.{"other"};
    try t.expect(!before.eql(try rowSpecDigest(spec)));
}

test "manifest payload identities exactly match the precommitted generator set" {
    var spec = fixtures.spec(.zc4, 0);
    spec.shape.workload.rr = fixtures.victim64;
    spec.required_evidence = &fixtures.required_a8_two;
    var slugs: [128]u8 = undefined;
    const rows = try declareRows(t.allocator, &.{spec}, &slugs);
    defer t.allocator.free(rows);
    const run = fixtures.run(rows);
    try verifyRun(run);
    var manifest = fixtures.manifest(rows[0]);
    try verifyManifest(manifest, run);
    manifest.assigned_identities = fixtures.assigned[0..1];
    try t.expectError(error.RequiredSubjectWithoutIdentity, verifyManifest(manifest, run));
    var ids = fixtures.assigned;
    ids[1].actor_id = "other";
    manifest.assigned_identities = &ids;
    try t.expectError(error.UnrequiredPayloadIdentity, verifyManifest(manifest, run));
    ids = fixtures.assigned;
    ids[1].value = ids[0].value;
    try t.expectError(error.DuplicatePayloadIdentity, verifyManifest(manifest, run));
    ids = fixtures.assigned;
    ids[1] = ids[0];
    try t.expectError(error.DuplicateActorIdentity, verifyManifest(manifest, run));
    manifest.assigned_identities = &fixtures.assigned;
    var buffer: [16384]u8 = undefined;
    const json = try canonicalJson(manifest, &buffer);
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const parsed = try parseManifestLeaky(arena.allocator(), json, run);
    try t.expectEqualStrings("gen1", parsed.row_spec.shape.workload.rr.generator_actor_ids[1]);
}

test "evidence keys have fixed dotted external names that round-trip through JSON" {
    try t.expectEqualStrings("a8.payload_verification", EvidenceKey.a8_payload_verification.text());
    try t.expectEqualStrings("a3.fin_eof", EvidenceKey.a3_fin_eof.text());
    try t.expectEqual(EvidenceKey.b7_kernel_source_identity, EvidenceKey.parse("b7.kernel_source_identity").?);
    try t.expect(EvidenceKey.parse("a8_payload_verification") == null);
    const all = std.enums.values(EvidenceKey);
    var buffer: [512]u8 = undefined;
    var w = std.Io.Writer.fixed(&buffer);
    try std.json.Stringify.value(all, .{}, &w);
    try t.expectEqualStrings("[\"a8.payload_verification\",\"a1.opcode_identity\",\"a2.charged_pages\",\"a3.fin_eof\",\"a4.transition_refcount\",\"a5.cpu_attribution\",\"a5.component_health\",\"a6.hardstop_history\",\"b6.creator_attestation\",\"b7.kernel_source_identity\"]", w.buffered());
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const parsed = try std.json.parseFromSliceLeaky([]EvidenceKey, arena.allocator(), w.buffered(), .{});
    try t.expectEqualSlices(EvidenceKey, all, parsed);
    try t.expectError(error.UnexpectedToken, std.json.parseFromSliceLeaky(EvidenceKey, arena.allocator(), "\"a3_fin_eof\"", .{}));
}

test "every gap class reports its own code through the analyzer, not merely a code of the right status class" {
    // The comptime check beside `refusalCode` only proves each class reports
    // *a* code of the status class it asserts, so two invalid classes could be
    // swapped and stay comptime-legal. `retained_incomplete` and
    // `row_spec_incoherent` have no production fixture that reaches
    // `assessWith`, so without this they would be mapped but never exercised.
    var slugs: [128]u8 = undefined;
    const rows = try singleRow(t.allocator, .zc4, &slugs);
    defer t.allocator.free(rows);
    var man = fixtures.manifest(rows[0]);
    const one = [_]EvidenceRequirement{.{ .key = .b7_kernel_source_identity, .subject_actor_id = "kernel", .producer_actor_id = "collector" }};
    man.row_spec.required_evidence = &one;
    const b7 = [_]EvidenceKey{.b7_kernel_source_identity};
    const kernel = fixtures.artifactFrom("raw/kernel.txt", "collector", &fixtures.subject_kernel, "present: true\n", &b7, .none);
    inline for (.{
        .{ GapClass.unestablished, ReasonCode.evidence_admission_refused, Classification.unestablished },
        .{ GapClass.analyzer_limit, ReasonCode.evidence_analyzer_limit, Classification.invalid },
        .{ GapClass.retained_incomplete, ReasonCode.evidence_retained_incomplete, Classification.invalid },
        .{ GapClass.row_spec_incoherent, ReasonCode.harness_required_config_wrong, Classification.invalid },
    }) |case| {
        const Mock = struct {
            fn verify(_: VerifyInput) VerifyOutcome {
                return .{ .state = .unverifiable, .admission_gap = .{ .text = "a mock verifier's stated gap", .class = case[0] } };
            }
        };
        const mock = [_]Verifier{.{ .key = .b7_kernel_source_identity, .name = "test.mock_class", .version = 0, .verify = &Mock.verify }};
        const seen = try assessForTest(t.allocator, man, &.{kernel}, &mock);
        defer seen.deinit(t.allocator);
        try t.expectEqual(EvidenceState.unverifiable, seen.entries[0].state);
        try t.expectEqual(@as(usize, 1), seen.reasons.len);
        try t.expectEqual(case[1], seen.reasons[0].code);
        try t.expectEqualStrings("a mock verifier's stated gap", seen.reasons[0].detail.actual.?);
        // only the unestablished class may move a row out of invalid
        try t.expectEqual(case[2], classify(seen.reasons));
    }
}

test "every gap a production verifier can refuse with carries the class the contract gives it" {
    // The class decides what a refusal reports, so a classification stated only
    // in a declaration is an assertion no test makes. Every gap the production
    // verifiers can return is enumerated here with the source that settles it,
    // and the enumeration is checked against the verifiers' own declarations
    // below, so a gap added without an entry fails here rather than passing.
    const fin = @import("validation_fin.zig");
    const trace = @import("validation_trace.zig");
    const live = @import("validation_live.zig");
    const a5 = @import("validation_a5.zig");
    const a2 = @import("validation_a2.zig");
    const b6 = @import("validation_b6.zig");
    const b7 = @import("validation_b7.zig");
    const Case = struct { gap: AdmissionGap, class: GapClass };
    const cases = [_]Case{
        // §8: "the required scenario was not armed or could not be observed".
        // No retained actor-to-observed-binary binding means the arming record
        // establishes no subject to judge, for any of the five subjects.
        .{ .gap = fin.binary_binding_gap, .class = .unestablished },
        .{ .gap = trace.binary_binding_gap, .class = .unestablished },
        .{ .gap = live.binary_binding_gap, .class = .unestablished },
        .{ .gap = a5.binary_binding_gap, .class = .unestablished },
        .{ .gap = a2.binary_binding_gap, .class = .unestablished },
        .{ .gap = b6.binary_binding_gap, .class = .unestablished },
        // Nothing of the required kind was recorded, so nothing is observable.
        .{ .gap = trace.no_send_gap, .class = .unestablished },
        .{ .gap = trace.no_zero_copy_send_gap, .class = .unestablished },
        .{ .gap = trace.no_connection_gap, .class = .unestablished },
        .{ .gap = live.no_history_gap, .class = .unestablished },
        // ADR-0027: "a component the roster declares and no producer covers is
        // uncovered, which is a blocking gap and `unestablished`".
        .{ .gap = a5.health_uncovered_gap, .class = .unestablished },
        // A roster that declares the actor no component at all is a different
        // condition from the sentence above, and is settled by the more general
        // ADR-0027 ruling that missing component-health evidence stays
        // `unestablished`: no health obligation is stated for the actor, so its
        // health is missing rather than defective.
        .{ .gap = a5.no_component_gap, .class = .unestablished },
        // §3: "If the version-matched account/release probe cannot be armed,
        // charged pages are missing", and §8 names that probe by example.
        .{ .gap = a2.qualification_gap, .class = .unestablished },
        .{ .gap = a2.attempt_incomplete_gap, .class = .unestablished },
        .{ .gap = a2.subject_scope_gap, .class = .unestablished },
        // §6 as amended: "A break anywhere in the chain [...] makes every cell
        // whose meaning depends on the accounting bypass `unestablished`".
        .{ .gap = b6.authentication_gap, .class = .unestablished },
        .{ .gap = b6.attestation_binding_gap, .class = .unestablished },
        .{ .gap = b6.handle_correlation_gap, .class = .unestablished },
        .{ .gap = b6.namespace_unmatched_gap, .class = .unestablished },
        .{ .gap = b6.subject_unarmed_gap, .class = .unestablished },
        .{ .gap = b6.subject_scope_gap, .class = .unestablished },
        // Section 6 as amended, B7: "without that audit the cell is
        // `unestablished`", and the review ruling: "a vendor kernel is
        // admissible only with its source package and a backport/source audit
        // showing the accounting site matches the contract's assumption;
        // otherwise that cell is `unestablished`". A profile nobody anchored,
        // an image or boot that is not the one profiled, a cell of the wrong
        // tag and an accounting site the note did not audit are each that
        // condition from a different side.
        .{ .gap = b7.profile_unreviewed_gap, .class = .unestablished },
        .{ .gap = b7.build_identity_gap, .class = .unestablished },
        .{ .gap = b7.boot_scope_gap, .class = .unestablished },
        .{ .gap = b7.cell_mismatch_gap, .class = .unestablished },
        .{ .gap = b7.attach_name_bound_gap, .class = .analyzer_limit },
        .{ .gap = b7.vendor_audit_gap, .class = .unestablished },
        .{ .gap = b7.accounting_site_gap, .class = .unestablished },
        // A fixed bound, table or encoding in this analyzer. The evidence may
        // be perfect; what is defective is the reader, so the repo's own
        // precedent for an A7 analyzer defect applies and the class is invalid.
        .{ .gap = fin.flow_bound_gap, .class = .analyzer_limit },
        .{ .gap = trace.table_gap, .class = .analyzer_limit },
        .{ .gap = live.obligation_bound_gap, .class = .analyzer_limit },
        .{ .gap = live.connection_bound_gap, .class = .analyzer_limit },
        .{ .gap = live.scope_text_gap, .class = .analyzer_limit },
        .{ .gap = a5.thread_bound_gap, .class = .analyzer_limit },
        .{ .gap = a5.component_bound_gap, .class = .analyzer_limit },
        .{ .gap = a5.extent_bound_gap, .class = .analyzer_limit },
        .{ .gap = a2.source_bound_gap, .class = .analyzer_limit },
        .{ .gap = b6.source_bound_gap, .class = .analyzer_limit },
        .{ .gap = b7.source_bound_gap, .class = .analyzer_limit },
        // B7's `audited_tags` is a table in this analyzer, exactly as A1's
        // opcode table is: a tag it does not hold is a limit of the reader.
        .{ .gap = b7.unaudited_tag_gap, .class = .analyzer_limit },
        .{ .gap = b7.anchor_tag_gap, .class = .analyzer_limit },
        .{ .gap = context_gap, .class = .analyzer_limit },
        .{ .gap = unimplemented_positive_gap, .class = .analyzer_limit },
        // §8's "incomplete required metric": the producer's own record says the
        // retained evidence is not whole. This one does accuse the producer.
        .{ .gap = live.history_incomplete_gap, .class = .retained_incomplete },
        .{ .gap = live.producer_loss_gap, .class = .retained_incomplete },
        // Neither the evidence nor the reader: the row specification the
        // analyzer was handed contradicts itself, which is §8's defective
        // harness. It reuses `harness.required_config_wrong` rather than
        // minting a fourth code because that code already reports exactly this
        // defect from the other direction -- `outcome.opcode_violations` uses
        // it when the row *ran* without the opcode configuration it declared,
        // and this is the same row declaring no opcode to run under. One
        // condition, stated before or after the fact, keeps one code.
        .{ .gap = trace.undeclared_opcode_gap, .class = .row_spec_incoherent },
        // The run declares a kernel cell whose SENDMSG_ZC assumption the
        // companion note's audit of its own tag contradicts, or the row names
        // a cell the run never declared. Neither the evidence nor the reader
        // is wrong; the specification is, and the same code reports it.
        .{ .gap = b7.cell_assumption_gap, .class = .row_spec_incoherent },
        .{ .gap = b7.undeclared_cell_gap, .class = .row_spec_incoherent },
    };
    var counts = std.enums.EnumArray(GapClass, usize).initFill(0);
    for (cases) |case| {
        try t.expectEqual(case.class, case.gap.class);
        try t.expect(case.gap.text.len != 0);
        // the refusal a gap reports must be the class it asserts
        const asserted: StatusClass = if (case.class == .unestablished) .unestablished else .invalid;
        try t.expectEqual(asserted, refusalCode(case.class).statusClass());
        counts.set(case.class, counts.get(case.class) + 1);
    }
    // Reflective completeness: every `AdmissionGap` the seven production
    // verifiers declare must be listed above. This is what makes the list a
    // check rather than a comment -- a hand-maintained table that nothing
    // compares against the source would stay green for a gap nobody classified.
    var declared: usize = 0;
    inline for (.{ fin, trace, live, a5, a2, b6, b7 }) |module| {
        inline for (@typeInfo(module).@"struct".decls) |decl| {
            if (comptime std.mem.endsWith(u8, decl.name, "_gap") and
                @TypeOf(@field(module, decl.name)) == AdmissionGap)
            {
                declared += 1;
                var listed = false;
                for (cases) |case| {
                    if (std.mem.eql(u8, case.gap.text, @field(module, decl.name).text)) listed = true;
                }
                if (!listed) {
                    std.debug.print("gap declared but never classified: {s}\n", .{decl.name});
                    return error.GapNotClassified;
                }
            }
        }
    }
    try t.expectEqual(@as(usize, 46), declared);
    try t.expectEqual(@as(usize, 27), counts.get(.unestablished));
    try t.expectEqual(@as(usize, 16), counts.get(.analyzer_limit));
    try t.expectEqual(@as(usize, 2), counts.get(.retained_incomplete));
    try t.expectEqual(@as(usize, 3), counts.get(.row_spec_incoherent));
    // 46 gap constants declared across the seven verifiers, plus the two this
    // module owns and every verifier shares.
    try t.expectEqual(@as(usize, 48), cases.len);
    // Only `unestablished` may lower a row out of `invalid`; the other three
    // stay invalid, so no reclassification here can soften a defective row.
    try t.expectEqual(ReasonCode.evidence_admission_refused, refusalCode(.unestablished));
    try t.expectEqual(ReasonCode.harness_required_config_wrong, refusalCode(.row_spec_incoherent));
    try t.expectEqual(StatusClass.invalid, ReasonCode.evidence_analyzer_limit.statusClass());
    try t.expectEqual(StatusClass.invalid, ReasonCode.evidence_retained_incomplete.statusClass());
    try t.expectEqual(StatusClass.unestablished, ReasonCode.evidence_admission_refused.statusClass());
}

test "reason registry: fixed class per code, namespace, precedence, no comparison-level codes" {
    try t.expectEqualStrings("zl4.issue77.harness.required_config_wrong", ReasonCode.harness_required_config_wrong.text());
    try t.expectEqual(StatusClass.invalid, ReasonCode.harness_required_config_wrong.statusClass());
    try t.expectEqual(StatusClass.unestablished, ReasonCode.provenance_missing_field.statusClass());
    try t.expectEqual(StatusClass.invalid, ReasonCode.evidence_no_typed_verifier.statusClass());
    try t.expectEqual(StatusClass.failed, ReasonCode.gate_slow_reader_reaped_non_intentional.statusClass());
    try t.expectEqual(StatusClass.note, ReasonCode.note_loopback_profile_only.statusClass());
    try t.expectEqual(StatusClass.note, ReasonCode.note_attempt_aborted.statusClass());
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

test "supersession: structured cause tied to the prior result; never over failed/pass" {
    const causes = [_]ReasonCode{.harness_verifier_not_armed};
    const sup = fixtures.supersession(1, .invalid, false, &causes);
    try checkDeclaration(1, .none, null);
    try t.expectError(error.FirstAttemptHasPrior, checkDeclaration(1, .unclassified, null));
    try t.expectError(error.SupersessionOnFirstAttempt, checkDeclaration(1, .none, sup));
    try t.expectError(error.SupersessionIncomplete, checkDeclaration(2, .none, null));
    try t.expectError(error.PriorAttemptMissing, checkDeclaration(2, .none, sup));
    try t.expectError(error.PriorAttemptUnclassified, checkDeclaration(2, .unclassified, sup));
    const prior_invalid: PriorAttemptState = .{ .classified = .{ .classification = .invalid, .aborted = false, .reason_codes = &causes } };
    try checkDeclaration(2, prior_invalid, sup);
    // the cited cause must be one the prior result recorded
    const uncited = [_]ReasonCode{.harness_affinity_failed};
    try t.expectError(error.SupersessionCauseNotRecorded, checkDeclaration(2, prior_invalid, fixtures.supersession(1, .invalid, false, &uncited)));
    // the declared prior outcome must match the recorded one
    try t.expectError(error.SupersessionOutcomeMismatch, checkDeclaration(2, prior_invalid, fixtures.supersession(1, .unestablished, false, &causes)));
    try t.expectError(error.SupersessionOutcomeMismatch, checkDeclaration(2, prior_invalid, fixtures.supersession(1, .invalid, true, &causes)));
    // aborted prior with an unestablished cause
    const probe = [_]ReasonCode{.arming_probe_unavailable};
    const prior_aborted: PriorAttemptState = .{ .classified = .{ .classification = .unestablished, .aborted = true, .reason_codes = &[_]ReasonCode{ .arming_probe_unavailable, .note_attempt_aborted } } };
    try checkDeclaration(2, prior_aborted, fixtures.supersession(1, .unestablished, true, &probe));
    // causes must be causal: notes and gate failures are not
    const note = [_]ReasonCode{.note_attempt_aborted};
    try t.expectError(error.SupersessionCauseNotCausal, checkDeclaration(2, prior_aborted, fixtures.supersession(1, .unestablished, true, &note)));
    try t.expectError(error.SupersessionNotAdjacent, checkDeclaration(3, prior_invalid, sup));
    var empty = sup;
    empty.prior_reason_codes = &.{};
    try t.expectError(error.SupersessionIncomplete, checkDeclaration(2, prior_invalid, empty));
    empty = sup;
    empty.correction = "";
    try t.expectError(error.SupersessionIncomplete, checkDeclaration(2, prior_invalid, empty));
    const gate = [_]ReasonCode{.gate_corrupt_bytes};
    try t.expectError(error.ValidAttemptNotSupersedable, checkDeclaration(2, .{ .classified = .{ .classification = .failed, .aborted = false, .reason_codes = &gate } }, fixtures.supersession(1, .failed, false, &gate)));
    try t.expectError(error.ValidAttemptNotSupersedable, checkDeclaration(2, .{ .classified = .{ .classification = .pass, .aborted = false, .reason_codes = &.{} } }, sup));
}

test "manifest verification binds run, row digest, supersession shape and A8 subject identities" {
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
    bad.supersession = fixtures.supersession(1, .invalid, false, &fixtures.retry_causes);
    try verifyManifest(bad, run);
    bad.attempt.attempt_no = 3;
    try t.expectError(error.SupersessionNotAdjacent, verifyManifest(bad, run));
    bad = m;
    const observed = [_]ActorIdentity{fixtures.proxy_identity};
    bad.assigned_identities = &observed;
    try t.expectError(error.ObservedIdentityInManifest, verifyManifest(bad, run));
    // an A8 requirement whose subject has no assigned payload identity cannot be verified
    bad = m;
    bad.assigned_identities = &.{};
    try t.expectError(error.RequiredSubjectWithoutIdentity, verifyManifest(bad, run));
    bad.assigned_identities = &fixtures.assigned;
    try t.expectError(error.UnrequiredPayloadIdentity, verifyManifest(bad, run));
}

test "milestones: strict sequence ending at collected or a causally recorded abort" {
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
    // artifact paths live under raw/ and are unique
    const escape = [_]ArtifactRef{.{ .path = "../manifest.json", .bytes = 0, .sha256 = sha256Hex(""), .producer_actor_id = "gen0", .subject_actor_ids = &.{"gen0"}, .clock_domain = .none, .role = .evidence, .evidence_keys = &fixtures.no_keys }};
    var escaped = ok;
    escaped[4].raw_artifacts = &escape;
    try t.expectError(error.ArtifactPathNotRaw, verifyMilestones(attempt, &escaped));
    const twice = [_]ArtifactRef{ fixtures.artifact("", &fixtures.a8_keys, .monotonic).ref, fixtures.artifact("x", &fixtures.a8_keys, .monotonic).ref };
    escaped[4].raw_artifacts = &twice;
    try t.expectError(error.DuplicateArtifactPath, verifyMilestones(attempt, &escaped));
    // aborts carry a causal code; a bare aborted milestone or a non-causal code is refused
    const aborted = [_]Milestone{ ok[0], ok[1], fixtures.aborted(attempt, 2, .harness_affinity_failed, .{ .actor_id = "proxy" }) };
    try verifyMilestones(attempt, &aborted);
    const bare = [_]Milestone{ ok[0], fixtures.milestone(attempt, .aborted, 1, null) };
    try t.expectError(error.MilestoneAbortMisplaced, verifyMilestones(attempt, &bare));
    var stray = ok;
    stray[1].abort = .{ .code = .harness_affinity_failed, .detail = .{} };
    try t.expectError(error.MilestoneAbortMisplaced, verifyMilestones(attempt, &stray));
    const gate_abort = [_]Milestone{ ok[0], fixtures.aborted(attempt, 1, .gate_corrupt_bytes, .{}) };
    try t.expectError(error.AbortCodeNotCausal, verifyMilestones(attempt, &gate_abort));
    const note_abort = [_]Milestone{ ok[0], fixtures.aborted(attempt, 1, .note_attempt_aborted, .{}) };
    try t.expectError(error.AbortCodeNotCausal, verifyMilestones(attempt, &note_abort));
    const after = [_]Milestone{ ok[0], fixtures.aborted(attempt, 1, .harness_operator_abort, .{}), fixtures.milestone(attempt, .started, 2, null) };
    try t.expectError(error.MilestoneAfterTerminal, verifyMilestones(attempt, &after));
    const foreign_attempt: AttemptId = .{ .run_id = fixtures.run_id, .row_id = attempt.row_id, .attempt_no = 2 };
    try t.expectError(error.ForeignMilestone, verifyMilestones(foreign_attempt, &ok));
}

fn a8Input(content: []const u8, assigned: ?[]const u8) VerifyInput {
    return .{ .key = .a8_payload_verification, .subject_actor_id = "gen0", .artifact = fixtures.artifact(content, &fixtures.a8_keys, .monotonic), .assigned_identity = assigned };
}

test "A8 verifier: v3 armed output is present, v2 absent, wrong identity mismatched, structural defects malformed" {
    const assigned: ?[]const u8 = fixtures.payload_run_id;
    const good = fixtures.a8Text("0");
    const ok = verifyA8(a8Input(good, assigned));
    try t.expectEqual(EvidenceState.present, ok.state);
    try t.expectEqual(@as(u64, 0), ok.integrity_failures.?);
    const corrupt = verifyA8(a8Input(fixtures.a8Text("1"), assigned));
    try t.expectEqual(EvidenceState.present, corrupt.state);
    try t.expectEqual(@as(u64, 1), corrupt.integrity_failures.?);
    try t.expectEqual(EvidenceState.absent, verifyA8(a8Input(fixtures.a8_v2, assigned)).state);
    try t.expectEqual(EvidenceState.mismatched, verifyA8(a8Input(good, fixtures.payload_run_id_1)).state);
    try t.expectEqual(EvidenceState.mismatched, verifyA8(a8Input(good, null)).state);
    const header_end = std.mem.indexOfScalar(u8, good, '\n').?;
    try t.expectEqual(EvidenceState.malformed, verifyA8(a8Input(good[0 .. header_end + 1], assigned)).state);
    try t.expectEqual(EvidenceState.malformed, verifyA8(a8Input(good[0 .. good.len - 1], assigned)).state);
    const unarmed_v3 = "rr-request-evidence version:3 generator:0 backend:0 " ++ fixtures.HEALTH ++ "\nrr-request-summary started:0 generator-health:unobserved\n";
    try t.expectEqual(EvidenceState.absent, verifyA8(a8Input(unarmed_v3, assigned)).state);
    try t.expectEqual(EvidenceState.malformed, verifyA8(a8Input("garbage\n", assigned)).state);
    try t.expectEqual(EvidenceState.malformed, verifyA8(a8Input("", assigned)).state);
    const lossy = try std.mem.replaceOwned(u8, t.allocator, good, "loss-free:1", "loss-free:0");
    defer t.allocator.free(lossy);
    try t.expectEqual(EvidenceState.malformed, verifyA8(a8Input(lossy, assigned)).state);
    const dropped = try std.mem.replaceOwned(u8, t.allocator, good, "dropped:0", "dropped:1");
    defer t.allocator.free(dropped);
    try t.expectEqual(EvidenceState.malformed, verifyA8(a8Input(dropped, assigned)).state);
    const incomplete = try std.mem.replaceOwned(u8, t.allocator, good, "deadline-incomplete:0", "deadline-incomplete:1");
    defer t.allocator.free(incomplete);
    try t.expectEqual(EvidenceState.malformed, verifyA8(a8Input(incomplete, assigned)).state);
    const summary_only = try std.fmt.allocPrint(t.allocator, "{s}{s}", .{ good[0 .. header_end + 1], good[std.mem.lastIndexOf(u8, good, "rr-request-summary ").?..] });
    defer t.allocator.free(summary_only);
    try t.expectEqual(EvidenceState.malformed, verifyA8(a8Input(summary_only, assigned)).state);
}

const A8Case = enum { clean, transport, outstanding, early_stop, setup_failed, setup_outstanding, dropped, dropped_corrupt, clipped, late64, corrupt64 };

/// Producer-generated fixtures exercise the actual version-3 wire format,
/// including counters for rows the bounded recorder did not retain.
fn generatedA8(case: A8Case, buffer: []u8) ![]const u8 {
    const evidence = @import("request_evidence.zig");
    var records: [1]evidence.Record = undefined;
    var trace = evidence.Trace{ .rows = &records, .size = if (case == .clipped) 16384 else 64, .run_cutoff_ns = 1000, .verify = .{ .run_id = try evidence.payload.parseRunId(fixtures.payload_run_id) } };
    const setup: evidence.Setup = switch (case) {
        .setup_failed => .{ .attempted = 1, .failed = 1 },
        .setup_outstanding => .{ .attempted = 1, .outstanding = 1 },
        else => .{ .attempted = 1, .ready = 1 },
    };
    if (case != .setup_failed and case != .setup_outstanding) {
        const count: usize = if (case == .dropped or case == .dropped_corrupt) 2 else 1;
        for (0..count) |i| {
            var request: evidence.Request = .{};
            try t.expect(try trace.begin(&request, 0, i == 0, 1 + i, -1));
            request.generation = 1;
            request.sequence = 1 + i;
            if (case == .transport) {
                try trace.finishObserved(&request, .failed, 10, -1, .{ .kind = .read, .code = 104 }, .{ .sent = 64, .received = 8, .verified = 8 });
            } else if (case == .outstanding or case == .early_stop) {
                try trace.finishObserved(&request, .outstanding, if (case == .early_stop) 10 else request.deadline_ns, -1, .{}, .{});
            } else if (case == .corrupt64 or (case == .dropped_corrupt and i == 1)) {
                try trace.finishObserved(&request, .failed, 10, -1, .{ .kind = .payload_mismatch }, .{ .sent = 64, .received = 64, .mismatch = .{ .offset = 0, .expected = 1, .actual = 2 } });
            } else {
                try trace.finishObserved(&request, .completed, if (case == .clipped or case == .late64) request.deadline_ns + 1 else 10, -1, .{}, .{ .sent = trace.size, .received = trace.size, .verified = trace.size });
            }
        }
    }
    var writer = std.Io.Writer.fixed(buffer);
    try trace.emit(&writer, 1, setup);
    return writer.buffered();
}

fn hasObservation(reasons: []const Reason, code: ReasonCode, field: []const u8, count: u64) bool {
    for (reasons) |r| if (r.code == code and r.detail.field != null and std.mem.eql(u8, r.detail.field.?, field) and r.detail.count == count) return true;
    return false;
}

test "A8 producer negatives are structurally present and classified by explicit contract reasons" {
    inline for (std.meta.tags(A8Case)) |case| {
        var text: [8192]u8 = undefined;
        const content = try generatedA8(case, &text);
        const outcome = verifyA8(a8Input(content, fixtures.payload_run_id));
        try t.expectEqual(EvidenceState.present, outcome.state);
        var slugs: [128]u8 = undefined;
        const bins = fixtures.binaries(4);
        var scenario = try Scenario.init(t.allocator, &slugs, &bins, content);
        defer scenario.deinit(t.allocator);
        const classified = try classifyAttempt(t.allocator, scenario.input());
        defer classified.deinit(t.allocator);
        const reasons = classified.result.reasons;
        try t.expect(!hasCode(reasons, .evidence_malformed));
        try t.expectEqual(if (case == .clean) Classification.pass else if (case == .corrupt64) Classification.failed else Classification.invalid, classified.result.classification);
        switch (case) {
            .clean => {},
            .transport => {
                try t.expectEqual(@as(u64, 1), outcome.nonintegrity_failures);
                try t.expect(hasObservation(reasons, .evidence_generator_failure, "nonintegrity-failures", 1));
                try t.expect(hasObservation(reasons, .evidence_cpu_attribution_missing, "nonintegrity-failures", 1));
                try t.expect(!hasCode(reasons, .gate_corrupt_bytes));
            },
            .outstanding, .early_stop => {
                try t.expectEqual(@as(u64, 1), outcome.outstanding);
                try t.expect(hasObservation(reasons, .evidence_clipped_sample, "outstanding", 1));
                if (case == .early_stop) try t.expect(hasObservation(reasons, .evidence_generator_failure, "deadline-incomplete", 1));
            },
            .setup_failed => try t.expect(hasObservation(reasons, .evidence_generator_failure, "setup-failed", 1)),
            .setup_outstanding => try t.expect(hasObservation(reasons, .evidence_generator_failure, "setup-outstanding", 1)),
            .dropped, .dropped_corrupt => {
                try t.expectEqual(@as(u64, 1), outcome.dropped);
                try t.expect(hasObservation(reasons, .evidence_dropped_samples, "dropped", 1));
                if (case == .dropped_corrupt) try t.expect(hasCode(reasons, .gate_corrupt_bytes));
            },
            .clipped => try t.expect(hasObservation(reasons, .evidence_clipped_sample, "clipped", 1)),
            .late64 => try t.expect(hasObservation(reasons, .evidence_cpu_attribution_missing, "deadline-violation", 1)),
            .corrupt64 => try t.expect(hasCode(reasons, .gate_corrupt_bytes)),
        }
    }
}

test "A8 malformed controls contradict producer status, totals, or terminal framing" {
    var buffer: [8192]u8 = undefined;
    const transport = try generatedA8(.transport, &buffer);
    const mutations = .{
        .{ "failed:1", "failed:0" },
        .{ "integrity:incomplete", "integrity:verified" },
        .{ "integrity:incomplete", "integrity:unknown" },
        .{ "status:error", "status:completed" },
        .{ "error-kind:read", "error-kind:none" },
        .{ "error-code:104", "error-code:bogus" },
        .{ "outstanding:0", "outstanding:1" },
        .{ "active:0", "active:1" },
        .{ "setup-attempted:1", "setup-attempted:0" },
        .{ "recorded:1", "recorded:1 recorded:1" },
        .{ "started:1", "started:18446744073709551616" },
        .{ "generation:1", "generation:0" },
        .{ "sequence:1", "sequence:0" },
        .{ "id:1", "id:0" },
        .{ "conn:0", "" },
        .{ "observed:10", "observed:bogus" },
        .{ "generator-cpu-start:-1", "" },
        .{ "clipped:0", "clipped:2" },
    };
    inline for (mutations) |mutation| {
        const bad = try std.mem.replaceOwned(u8, t.allocator, transport, mutation[0], mutation[1]);
        defer t.allocator.free(bad);
        try t.expectEqual(EvidenceState.malformed, verifyA8(a8Input(bad, fixtures.payload_run_id)).state);
    }
    const dropped = try generatedA8(.dropped, &buffer);
    const bad = try std.mem.replaceOwned(u8, t.allocator, dropped, "completed:2", "completed:1");
    defer t.allocator.free(bad);
    try t.expectEqual(EvidenceState.malformed, verifyA8(a8Input(bad, fixtures.payload_run_id)).state);
}

test "proxy process.json identity parses strictly enough to reconcile and never more" {
    switch (parseProcessIdentity(t.allocator, fixtures.process_json)) {
        .observed => |hex| try t.expectEqualStrings(fixtures.proxy_run_id, hex.slice()),
        else => return error.TestUnexpectedResult,
    }
    try t.expectEqual(ProcessIdentityOutcome.unavailable, parseProcessIdentity(t.allocator, fixtures.process_json_no_id));
    try t.expectEqual(ProcessIdentityOutcome.malformed, parseProcessIdentity(t.allocator, "{\"schema\":\"zl4-evidence\",\"version\":1}"));
    try t.expectEqual(ProcessIdentityOutcome.malformed, parseProcessIdentity(t.allocator, "{\"schema\":\"zl4-process-provenance\",\"version\":2,\"run_id\":null}"));
    try t.expectEqual(ProcessIdentityOutcome.malformed, parseProcessIdentity(t.allocator, "{\"schema\":\"zl4-process-provenance\",\"version\":1,\"run_id\":[1,2,3]}"));
    try t.expectEqual(ProcessIdentityOutcome.malformed, parseProcessIdentity(t.allocator, "not json"));
}

fn singleRow(allocator: std.mem.Allocator, contender: Contender, slugs: []u8) ![]RowEntry {
    const specs = [_]RowSpec{fixtures.spec(contender, 0)};
    return declareRows(allocator, &specs, slugs);
}

const TestInputBytes = struct { run: [65536]u8, manifest: [65536]u8, arming: [65536]u8, milestones: [65536]u8 };

fn refreshInputBytes(input: *ClassifyInput, storage: *TestInputBytes) !void {
    var writer = std.Io.Writer.fixed(&storage.run);
    try writeJson(input.run, &writer);
    input.run_bytes = writer.buffered();
    writer = std.Io.Writer.fixed(&storage.manifest);
    try writeJson(input.manifest, &writer);
    input.manifest_bytes = writer.buffered();
    if (input.arming) |arming| {
        writer = std.Io.Writer.fixed(&storage.arming);
        try writeJson(arming, &writer);
        input.arming_bytes = writer.buffered();
    } else input.arming_bytes = null;
    writer = std.Io.Writer.fixed(&storage.milestones);
    for (input.milestones) |milestone| try writeJson(milestone, &writer);
    input.milestones_bytes = writer.buffered();
}

fn hasCode(reasons: []const Reason, code: ReasonCode) bool {
    for (reasons) |r| if (r.code == code) return true;
    return false;
}

fn entryFor(entries: []const EvidenceEntry, key: EvidenceKey, subject: []const u8) ?EvidenceEntry {
    for (entries) |e| if (e.key == key and std.mem.eql(u8, e.subject_actor_id, subject)) return e;
    return null;
}

test "completeness: every predeclared A8 generator is required and verified on its own" {
    var slugs: [128]u8 = undefined;
    const rows = try singleRow(t.allocator, .zc4, &slugs);
    defer t.allocator.free(rows);
    var m = fixtures.manifest(rows[0]);
    m.row_spec.required_evidence = &fixtures.required_a8_two;
    m.row_spec.shape.workload.rr = fixtures.victim64;
    m.assigned_identities = &fixtures.assigned;
    const gen0 = fixtures.artifact(fixtures.a8Text("0"), &fixtures.a8_keys, .monotonic);
    const gen1 = fixtures.artifactFrom("raw/gen1.rr", "gen1", &fixtures.subject_gen1, fixtures.a8TextFor(fixtures.payload_run_id_1, "0"), &fixtures.a8_keys, .monotonic);
    // one clean generator does not satisfy the other's requirement
    const only0 = try assess(t.allocator, m, &.{gen0});
    defer only0.deinit(t.allocator);
    try t.expectEqual(EvidenceState.present, entryFor(only0.entries, .a8_payload_verification, "gen0").?.state);
    try t.expectEqual(EvidenceState.absent, entryFor(only0.entries, .a8_payload_verification, "gen1").?.state);
    try t.expectEqual(Classification.invalid, classify(only0.reasons));
    try t.expectEqual(ReasonCode.harness_verifier_not_armed, only0.reasons[0].code);
    try t.expectEqualStrings("gen1", only0.reasons[0].detail.actor_id.?);
    // both present: complete
    const both = try assess(t.allocator, m, &.{ gen0, gen1 });
    defer both.deinit(t.allocator);
    try t.expectEqual(@as(usize, 0), both.reasons.len);
    try t.expectEqual(@as(usize, 2), both.entries.len);
    // a generator that ran under the other's identity is mismatched, not borrowed
    const swapped = fixtures.artifactFrom("raw/gen1.rr", "gen1", &fixtures.subject_gen1, fixtures.a8Text("0"), &fixtures.a8_keys, .monotonic);
    const cross = try assess(t.allocator, m, &.{ gen0, swapped });
    defer cross.deinit(t.allocator);
    try t.expectEqual(EvidenceState.mismatched, entryFor(cross.entries, .a8_payload_verification, "gen1").?.state);
    try t.expect(hasCode(cross.reasons, .provenance_actor_identity_mismatch));
    // two artifacts for one requirement are ambiguous, never resolved by order
    const dup = fixtures.artifactFrom("raw/gen0-again.rr", "gen0", &fixtures.subject_gen0, fixtures.a8Text("7"), &fixtures.a8_keys, .monotonic);
    const ambiguous = try assess(t.allocator, m, &.{ gen0, dup, gen1 });
    defer ambiguous.deinit(t.allocator);
    try t.expectEqual(EvidenceState.ambiguous, entryFor(ambiguous.entries, .a8_payload_verification, "gen0").?.state);
    try t.expectEqual(ReasonCode.evidence_ambiguous_artifacts, ambiguous.reasons[0].code);
    try t.expectEqual(@as(u64, 2), ambiguous.reasons[0].detail.count.?);
    try t.expectEqual(Classification.invalid, classify(ambiguous.reasons));
    // duplicate requirements are a plan defect
    const twice = [_]EvidenceRequirement{ fixtures.required_a8[0], fixtures.required_a8[0] };
    m.row_spec.required_evidence = &twice;
    try t.expectError(error.DuplicateRequirement, assess(t.allocator, m, &.{gen0}));
}

// A1, A3, A4, A5 (both keys), A6 and B7 are no longer reserved: each has a
// replaying verifier. None of them can be admitted from the completeness pass
// alone, which has no validated attempt context, so they belong in this matrix
// as unverifiable keys. A2 and B6 also have registered verifiers now, but ones
// that admit nothing -- A2 while §3's account/release probe is unqualified, B6
// because §6's host reference is authenticated by an operator key that is never
// retained with the row. **Every key now has a verifier**, so the genuine
// no-verifier path is reached below only through an empty test registry.
test "completeness: a key can be present only through a registered production verifier; reserved keys reach present only via a test-only mock" {
    var slugs: [128]u8 = undefined;
    const rows = try singleRow(t.allocator, .zc4, &slugs);
    defer t.allocator.free(rows);
    var m = fixtures.manifest(rows[0]);
    const reserved = [_]EvidenceRequirement{
        .{ .key = .a1_opcode_identity, .subject_actor_id = "proxy", .producer_actor_id = "proxy" },
        .{ .key = .a2_charged_pages, .subject_actor_id = "proxy", .producer_actor_id = "collector" },
        .{ .key = .a3_fin_eof, .subject_actor_id = "gen0", .producer_actor_id = "gen0" },
        .{ .key = .a4_transition_refcount, .subject_actor_id = "proxy", .producer_actor_id = "proxy" },
        .{ .key = .a5_cpu_attribution, .subject_actor_id = "proxy", .producer_actor_id = "collector" },
        .{ .key = .a5_component_health, .subject_actor_id = "proxy", .producer_actor_id = "collector" },
        .{ .key = .a6_hardstop_history, .subject_actor_id = "proxy", .producer_actor_id = "collector" },
        .{ .key = .b6_creator_attestation, .subject_actor_id = "proxy", .producer_actor_id = "collector" },
        .{ .key = .b7_kernel_source_identity, .subject_actor_id = "kernel", .producer_actor_id = "collector" },
    };
    m.row_spec.required_evidence = &reserved;
    // no artifacts: every reserved key is absent with its fixed code
    const none = try assess(t.allocator, m, &.{});
    defer none.deinit(t.allocator);
    try t.expectEqual(reserved.len, none.entries.len);
    for (none.entries) |e| try t.expectEqual(EvidenceState.absent, e.state);
    try t.expectEqual(ReasonCode.harness_evidence_not_armed, none.reasons[0].code);
    try t.expectEqual(ReasonCode.arming_probe_unavailable, none.reasons[1].code);
    try t.expectEqual(ReasonCode.harness_verifier_not_armed, none.reasons[2].code);
    try t.expectEqual(EvidenceKey.a3_fin_eof, none.reasons[2].detail.evidence_key.?);
    try t.expectEqual(ReasonCode.harness_collector_not_armed, none.reasons[4].code);
    try t.expectEqualStrings("a5.attributed_collector", none.reasons[4].detail.collector.?);
    try t.expectEqual(ReasonCode.provenance_creator_attestation_unavailable, none.reasons[7].code);
    try t.expectEqual(ReasonCode.provenance_kernel_source_identity_unavailable, none.reasons[8].code);
    try t.expectEqual(Classification.invalid, classify(none.reasons));
    // a hand-authored file claiming presence under these keys is unverifiable, never present. The two
    // causes report differently and that is the whole point of the gap classes: a key with no verifier
    // registered at all (below, through an empty registry) reports `no_typed_verifier`, while A1/A3/A4/B7
    // each have one that ran and refused for want of the validated attempt context `assess` does not
    // supply. Both are invalid here, so the row's classification is unchanged -- what changed is that
    // the reason no longer tells a reader one key's story about another.
    const marker = "present: true\n";
    const a3 = [_]EvidenceKey{.a3_fin_eof};
    const fin = fixtures.artifactFrom("raw/gen0.fin", "gen0", &fixtures.subject_gen0, marker, &a3, .monotonic);
    const b7 = [_]EvidenceKey{.b7_kernel_source_identity};
    const kernel = fixtures.artifactFrom("raw/kernel.txt", "collector", &fixtures.subject_kernel, marker, &b7, .none);
    // one worker trace offered for both A1 and A4
    const a1a4 = [_]EvidenceKey{ .a1_opcode_identity, .a4_transition_refcount };
    const trace = fixtures.artifactFrom("raw/worker.jsonl", "proxy", &fixtures.subject_proxy, marker, &a1a4, .monotonic);
    const with_files = try assess(t.allocator, m, &.{ fin, kernel, trace });
    defer with_files.deinit(t.allocator);
    for (with_files.entries) |e| try t.expect(e.state != .present);
    try t.expectEqual(EvidenceState.unverifiable, entryFor(with_files.entries, .a3_fin_eof, "gen0").?.state);
    try t.expectEqual(EvidenceState.unverifiable, entryFor(with_files.entries, .b7_kernel_source_identity, "kernel").?.state);
    try t.expectEqual(EvidenceState.unverifiable, entryFor(with_files.entries, .a1_opcode_identity, "proxy").?.state);
    try t.expectEqual(EvidenceState.unverifiable, entryFor(with_files.entries, .a4_transition_refcount, "proxy").?.state);
    try t.expectEqualStrings("raw/worker.jsonl", entryFor(with_files.entries, .a1_opcode_identity, "proxy").?.artifact.?);
    try t.expectEqualStrings("raw/worker.jsonl", entryFor(with_files.entries, .a4_transition_refcount, "proxy").?.artifact.?);
    try t.expectEqualStrings("a3.fin_eof", entryFor(with_files.entries, .a3_fin_eof, "gen0").?.verifier.?);
    try t.expectEqual(ReasonCode.evidence_analyzer_limit, with_files.reasons[0].code);
    try t.expectEqualStrings(context_gap.text, with_files.reasons[0].detail.actual.?);
    try t.expectEqual(ReasonCode.evidence_analyzer_limit, with_files.reasons[2].code);
    try t.expectEqual(EvidenceKey.a3_fin_eof, with_files.reasons[2].detail.evidence_key.?);
    // B7 now has a registered verifier that requires the validated attempt
    // context, so from the completeness pass it refuses with the shared
    // context gap exactly as A3 does -- and never with `no_typed_verifier`.
    try t.expectEqual(ReasonCode.evidence_analyzer_limit, with_files.reasons[8].code);
    try t.expectEqual(EvidenceKey.b7_kernel_source_identity, with_files.reasons[8].detail.evidence_key.?);
    try t.expectEqualStrings(context_gap.text, with_files.reasons[8].detail.actual.?);
    try t.expectEqualStrings("b7.kernel_source_identity", entryFor(with_files.entries, .b7_kernel_source_identity, "kernel").?.verifier.?);
    try t.expect(!hasCode(with_files.reasons, .evidence_no_typed_verifier));
    try t.expectEqual(Classification.invalid, classify(with_files.reasons));
    // The genuine no-verifier condition still has exactly one meaning and
    // still carries no gap, because nothing ran to state one. With every key
    // registered in production it is reachable only through an empty registry.
    const unregistered = try assessForTest(t.allocator, m, &.{kernel}, &.{});
    defer unregistered.deinit(t.allocator);
    try t.expectEqual(EvidenceState.unverifiable, entryFor(unregistered.entries, .b7_kernel_source_identity, "kernel").?.state);
    try t.expectEqual(@as(?[]const u8, null), entryFor(unregistered.entries, .b7_kernel_source_identity, "kernel").?.verifier);
    try t.expectEqual(ReasonCode.evidence_no_typed_verifier, unregistered.reasons[8].code);
    try t.expectEqual(@as(?[]const u8, null), unregistered.reasons[8].detail.actual);
    // timing-dependent key with a non-monotonic producer is unverifiable and invalid
    const a5 = [_]EvidenceKey{.a5_cpu_attribution};
    const timed = fixtures.artifactFrom("raw/cpu.jsonl", "collector", &fixtures.subject_proxy, marker, &a5, .boottime);
    const wrong_clock = try assess(t.allocator, m, &.{timed});
    defer wrong_clock.deinit(t.allocator);
    try t.expectEqual(EvidenceState.unverifiable, entryFor(wrong_clock.entries, .a5_cpu_attribution, "proxy").?.state);
    try t.expectEqual(ReasonCode.provenance_clock_domain_mismatch, wrong_clock.reasons[4].code);
    try t.expectEqualStrings("boottime", wrong_clock.reasons[4].detail.actual.?);
    // the generic machinery accepts typed verifiers only when tests inject them
    const Mock = struct {
        fn verify(input: VerifyInput) VerifyOutcome {
            return .{ .state = if (std.mem.eql(u8, input.artifact.content, "present: true\n")) .present else .malformed };
        }
    };
    const mock = [_]Verifier{
        .{ .key = .b7_kernel_source_identity, .name = "test.mock_b7", .version = 0, .verify = &Mock.verify },
        .{ .key = .a1_opcode_identity, .name = "test.mock_a1", .version = 0, .verify = &Mock.verify },
        .{ .key = .a4_transition_refcount, .name = "test.mock_a4", .version = 0, .verify = &Mock.verify },
    };
    const mocked = try assessForTest(t.allocator, m, &.{ kernel, trace }, &mock);
    defer mocked.deinit(t.allocator);
    try t.expectEqual(EvidenceState.present, entryFor(mocked.entries, .b7_kernel_source_identity, "kernel").?.state);
    try t.expectEqualStrings("test.mock_b7", entryFor(mocked.entries, .b7_kernel_source_identity, "kernel").?.verifier.?);
    // the single trace satisfies both A1 and A4 under their own verifiers
    try t.expectEqual(EvidenceState.present, entryFor(mocked.entries, .a1_opcode_identity, "proxy").?.state);
    try t.expectEqual(EvidenceState.present, entryFor(mocked.entries, .a4_transition_refcount, "proxy").?.state);
    try t.expectEqual(reserved.len - 3, mocked.reasons.len);
    var bad = kernel;
    bad.content = "nope\n";
    const mocked_bad = try assessForTest(t.allocator, m, &.{bad}, &mock);
    defer mocked_bad.deinit(t.allocator);
    try t.expectEqual(EvidenceState.malformed, entryFor(mocked_bad.entries, .b7_kernel_source_identity, "kernel").?.state);
    try t.expect(hasCode(mocked_bad.reasons, .evidence_malformed));
    // A registered verifier that does not yet admit a positive result cannot
    // produce one: its `present` is demoted to `unverifiable`, whatever the
    // verifier body returned. This is the barrier the reserved keys inherit
    // when they are registered before they can actually establish anything.
    const reserved_mock = [_]Verifier{
        .{ .key = .b7_kernel_source_identity, .name = "test.mock_b7", .version = 0, .verify = &Mock.verify, .admits_present = false },
    };
    const withheld = try assessForTest(t.allocator, m, &.{kernel}, &reserved_mock);
    defer withheld.deinit(t.allocator);
    const held = entryFor(withheld.entries, .b7_kernel_source_identity, "kernel").?;
    try t.expectEqual(EvidenceState.unverifiable, held.state);
    try t.expectEqualStrings("test.mock_b7", held.verifier.?);
    // The demotion is this analyzer withholding an admission it has recorded
    // it cannot make, so it reports an analyzer limit and stays invalid. It is
    // not `no_typed_verifier`: a verifier is registered and did run.
    try t.expect(hasCode(withheld.reasons, .evidence_analyzer_limit));
    try t.expect(!hasCode(withheld.reasons, .evidence_no_typed_verifier));
    const gap = for (withheld.reasons) |r| {
        if (r.code == .evidence_analyzer_limit and r.detail.actual != null) break r.detail.actual.?;
    } else return error.TestUnexpectedResult;
    try t.expectEqualStrings(unimplemented_positive_gap.text, gap);
    try t.expectEqual(Classification.invalid, classify(withheld.reasons));
    // A verifier that refuses without stating a gap has told the analyzer
    // nothing it can report, so the refusal falls back to the analyzer-defect
    // code and its invalid class rather than to the softest one available.
    // Nothing may reach `unestablished` by omission.
    const Silent = struct {
        fn verify(_: VerifyInput) VerifyOutcome {
            return .{ .state = .unverifiable };
        }
    };
    const silent = [_]Verifier{.{ .key = .b7_kernel_source_identity, .name = "test.mock_silent", .version = 0, .verify = &Silent.verify }};
    const unstated = try assessForTest(t.allocator, m, &.{kernel}, &silent);
    defer unstated.deinit(t.allocator);
    try t.expectEqual(EvidenceState.unverifiable, entryFor(unstated.entries, .b7_kernel_source_identity, "kernel").?.state);
    try t.expect(hasCode(unstated.reasons, .evidence_no_typed_verifier));
    try t.expect(!hasCode(unstated.reasons, .evidence_admission_refused));
    try t.expectEqual(Classification.invalid, classify(unstated.reasons));
}

const Scenario = struct {
    rows: []RowEntry,
    run: Run,
    run_bytes: []const u8,
    manifest: Manifest,
    manifest_bytes: []const u8,
    arming: Arming,
    arming_bytes: []const u8,
    milestones: [5]Milestone,
    milestones_bytes: []const u8,
    artifact: ArtifactInput,
    buffers: *Buffers,
    const Buffers = struct { refs: [2]ArtifactRef, artifacts: [2]ArtifactInput, run: [65536]u8, manifest: [65536]u8, arming: [65536]u8, milestones: [65536]u8 };

    fn init(allocator: std.mem.Allocator, slugs: []u8, bins: []const ObservedBinary, content: []const u8) !Scenario {
        var s: Scenario = undefined;
        s.buffers = try allocator.create(Buffers);
        s.rows = try singleRow(allocator, .zc4, slugs);
        s.run = fixtures.run(s.rows);
        s.manifest = fixtures.manifest(s.rows[0]);
        s.arming = fixtures.arming(s.manifest, bins);
        s.artifact = fixtures.artifact(content, &fixtures.a8_keys, .monotonic);
        const process = fixtures.processArtifact(fixtures.process_json);
        s.buffers.refs = .{ s.artifact.ref, process.ref };
        s.buffers.artifacts = .{ s.artifact, process };
        s.milestones = fixtures.lifecycle(s.manifest.attempt, &s.buffers.refs);
        var w = std.Io.Writer.fixed(&s.buffers.run);
        try writeJson(s.run, &w);
        s.run_bytes = w.buffered();
        w = std.Io.Writer.fixed(&s.buffers.manifest);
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
            .run_bytes = self.run_bytes,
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

test "A8 memory and fragmented source parity for clean corrupt short trailing and oversized lines" {
    const good = fixtures.a8Text("0");
    const trailing = try std.mem.concat(t.allocator, u8, &.{ good, "extra\n" });
    defer t.allocator.free(trailing);
    const huge = try t.allocator.alloc(u8, 65538);
    defer t.allocator.free(huge);
    @memset(huge, 'x');
    huge[huge.len - 1] = '\n';
    const cases = [_][]const u8{ good, fixtures.a8Text("1"), good[0 .. good.len - 1], trailing, huge, "rr-request-evidence version:2\n" };
    for (cases) |text| {
        const memory = a8Input(text, fixtures.payload_run_id);
        var streamed = memory;
        var source: artifact_reader.TestSource = .{ .content = text, .max_read = 31 };
        streamed.artifact.content = &.{};
        streamed.artifact.source = source.source();
        try t.expectEqualDeep(verifyA8(memory), verifyA8(streamed));
        try t.expectEqual(source.opens, source.closes);
        try t.expect(source.largest_request <= 65536);
    }
}

test "streamed classifier and A8 preserve memory outcomes and reject read/final identity errors" {
    var slugs: [128]u8 = undefined;
    const bins = fixtures.binaries(4);
    var s = try Scenario.init(t.allocator, &slugs, &bins, fixtures.a8Text("0"));
    defer s.deinit(t.allocator);
    const memory = try classifyAttempt(t.allocator, s.input());
    defer memory.deinit(t.allocator);
    var sources = [_]artifact_reader.TestSource{
        .{ .content = s.buffers.artifacts[0].content },
        .{ .content = s.buffers.artifacts[1].content },
    };
    for (&s.buffers.artifacts, &sources) |*a, *source| {
        a.content = &.{};
        a.source = source.source();
    }
    const streamed = try classifyAttempt(t.allocator, s.input());
    defer streamed.deinit(t.allocator);
    try t.expectEqual(memory.result.classification, streamed.result.classification);
    try t.expectEqual(memory.result.reasons.len, streamed.result.reasons.len);
    for (sources) |source| {
        try t.expect(source.opens > 0 and source.opens == source.closes);
        try t.expect(source.largest_request <= artifact_reader.chunk_size);
    }
    const input: VerifyInput = .{ .key = .a8_payload_verification, .subject_actor_id = "gen0", .artifact = s.buffers.artifacts[0], .assigned_identity = fixtures.payload_run_id };
    sources[0].fail_read = true;
    try t.expectEqual(EvidenceState.malformed, verifyA8(input).state);
    try t.expectError(error.InjectedReadFailure, classifyAttempt(t.allocator, s.input()));
    sources[0].fail_read = false;
    sources[0].fail_close = true;
    try t.expectEqual(EvidenceState.malformed, verifyA8(input).state);
    try t.expectError(error.ArtifactChanged, classifyAttempt(t.allocator, s.input()));
    sources[0].fail_close = false;
    sources[0].content = "short\n";
    const short = try classifyAttempt(t.allocator, s.input());
    defer short.deinit(t.allocator);
    try t.expectEqual(Classification.invalid, short.result.classification);
    // A declared archive beyond the former 1 GiB limit must still be read,
    // never admitted on its size or hash label alone (fast portable fixture).
    s.buffers.artifacts[0].ref.bytes = (1 << 30) + 1;
    const large = try classifyAttempt(t.allocator, s.input());
    defer large.deinit(t.allocator);
    try t.expectEqual(Classification.invalid, large.result.classification);
    try t.expectEqual(sources[0].opens, sources[0].closes);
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
    try t.expectEqualStrings("gen0", c.result.evidence[0].subject_actor_id);
    try t.expectEqualStrings(PRODUCT_DECISION, c.result.product_decision);
    try t.expect(c.result.inputs.run_sha256.eql(sha256Hex(s.run_bytes)));
    try t.expect(c.result.inputs.manifest_sha256.eql(sha256Hex(s.manifest_bytes)));
    try t.expectEqual(@as(usize, 2), c.result.inputs.raw_artifacts.len);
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
    try t.expect(std.mem.indexOf(u8, w.buffered(), "\"key\":\"a8.payload_verification\"") != null);
    try t.expect(std.mem.indexOf(u8, w.buffered(), "a8_payload_verification") == null);
    var forged_present = c.result;
    const fake_a3 = [_]EvidenceEntry{.{ .key = .a3_fin_eof, .subject_actor_id = "gen0", .producer_actor_id = "gen0", .state = .present, .verifier = "fake", .verifier_version = 2, .artifact = "raw/gen0.fin" }};
    forged_present.evidence = &fake_a3;
    try t.expectError(error.PresentWithoutProductionVerifier, verifyResult(forged_present));
    // The descriptor-only A3 scaffold was version 1 and admitted nothing; a
    // result claiming presence under it is not the replaying verifier.
    var stale_a3 = fake_a3;
    stale_a3[0].verifier = "a3.fin_eof";
    stale_a3[0].verifier_version = 1;
    forged_present.evidence = &stale_a3;
    try t.expectError(error.PresentWithoutProductionVerifier, verifyResult(forged_present));
    // A key no verifier may mark present cannot be marked present by any name
    // or version. A2 stands in for that set from the other side: it is the one
    // key that *has* a registered production verifier and still admits
    // nothing, because §3's probe is unqualified. Its own name and version are
    // exactly what a forged result would reach for, so this is the case that
    // proves `admits_present` and not only the missing-verifier path.
    var reserved_present = [_]EvidenceEntry{.{ .key = .a2_charged_pages, .subject_actor_id = "proxy", .producer_actor_id = "collector", .state = .present, .verifier = "a2.charged_pages", .verifier_version = 1, .artifact = "raw/terminal.json" }};
    forged_present.evidence = &reserved_present;
    try t.expectError(error.ReservedEvidenceMarkedPresent, verifyResult(forged_present));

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

    var rb: [32768]u8 = undefined;
    w = std.Io.Writer.fixed(&rb);
    try writeJson(s.run, &w);
    try t.expect(std.mem.indexOf(u8, w.buffered(), "\"optimize\":\"ReleaseFast\"") != null);
    const run = try parseRunLeaky(arena.allocator(), w.buffered());
    const manifest = try parseManifestLeaky(arena.allocator(), s.manifest_bytes, run);
    try t.expect(manifest.attempt.eql(s.manifest.attempt));
    const arming = try parseArmingLeaky(arena.allocator(), s.arming_bytes);
    try t.expectEqualStrings(fixtures.boot_id, arming.host.boot_id);
    try t.expect(arming.binaries[1].experimental_zc_slots == null);
    const milestones = try parseMilestonesLeaky(arena.allocator(), s.milestones_bytes);
    try verifyMilestones(manifest.attempt, milestones);
    try t.expectEqual(@as(usize, 2), milestones[4].raw_artifacts.?.len);
    try t.expectEqual(@as(u64, 2_004), milestones[4].boottime_ns);
    try t.expectError(error.MalformedArtifact, parseMilestonesLeaky(arena.allocator(), s.milestones_bytes[0 .. s.milestones_bytes.len - 1]));
}

test "B7 persisted presence is refused without a reviewed production anchor" {
    var slugs: [128]u8 = undefined;
    const bins = fixtures.binaries(4);
    var s = try Scenario.init(t.allocator, &slugs, &bins, fixtures.a8Text("0"));
    defer s.deinit(t.allocator);
    const classified = try classifyAttempt(t.allocator, s.input());
    defer classified.deinit(t.allocator);
    try verifyResult(classified.result);

    var forged = classified.result;
    const entries = [_]EvidenceEntry{.{
        .key = .b7_kernel_source_identity,
        .subject_actor_id = "proxy",
        .producer_actor_id = "collector",
        .state = .present,
        .verifier = "b7.kernel_source_identity",
        .verifier_version = 1,
        .artifact = "raw/b7-kernel-identity.json",
    }};
    forged.evidence = &entries;
    try t.expectError(error.ReservedEvidenceMarkedPresent, verifyResult(forged));
    var buffer: [32768]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    try writeJson(forged, &writer);
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    try t.expectError(error.ReservedEvidenceMarkedPresent, parseResultLeaky(arena.allocator(), writer.buffered()));
}

test "result corrections require nonblank defect and correction and survive classification and JSON" {
    var slugs: [128]u8 = undefined;
    const bins = fixtures.binaries(4);
    var scenario = try Scenario.init(t.allocator, &slugs, &bins, fixtures.a8Text("0"));
    defer scenario.deinit(t.allocator);
    const base = try classifyAttempt(t.allocator, scenario.input());
    defer base.deinit(t.allocator);
    try verifyResult(base.result);
    var result = base.result;
    result.supersedes_result = 0;
    try t.expectError(error.MissingCorrectionReason, verifyResult(result));
    const bad = [_]ResultCorrection{
        .{ .defect = "", .correction = "fixed parser" },
        .{ .defect = " \t\r\n", .correction = "fixed parser" },
        .{ .defect = "parser defect", .correction = "" },
        .{ .defect = "parser defect", .correction = " \t\r\n" },
        .{ .defect = "\x0b\x0c", .correction = "fixed parser" },
        .{ .defect = "parser defect", .correction = "\x0b\x0c" },
    };
    for (bad) |correction| {
        result.correction_reason = correction;
        try t.expectError(error.MissingCorrectionReason, verifyResult(result));
    }
    var input = scenario.input();
    input.supersedes_result = 0;
    input.correction_reason = .{ .defect = "parser rejected transport observations", .correction = "separated parsing from verdict reasons" };
    const corrected = try classifyAttempt(t.allocator, input);
    defer corrected.deinit(t.allocator);
    try verifyResult(corrected.result);
    try t.expectEqualStrings(input.correction_reason.?.defect, corrected.result.correction_reason.?.defect);
    try t.expectEqualStrings(input.correction_reason.?.correction, corrected.result.correction_reason.?.correction);
    var buffer: [32768]u8 = undefined;
    const json = try canonicalJson(corrected.result, &buffer);
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const parsed = try parseResultLeaky(arena.allocator(), json);
    try t.expectEqualStrings(input.correction_reason.?.defect, parsed.correction_reason.?.defect);
    result = corrected.result;
    result.supersedes_result = null;
    try verifyResult(result); // a base may optionally retain a valid explanation
}

test "classifier: corrupt bytes fail; cohort, build-fingerprint, config and identity drift invalidate" {
    var slugs: [128]u8 = undefined;
    const bins4 = fixtures.binaries(4);
    var s = try Scenario.init(t.allocator, &slugs, &bins4, fixtures.a8Text("1"));
    defer s.deinit(t.allocator);
    var bytes: TestInputBytes = undefined;
    const failed = try classifyAttempt(t.allocator, s.input());
    defer failed.deinit(t.allocator);
    try t.expectEqual(Classification.failed, failed.result.classification);
    try t.expect(hasCode(failed.result.reasons, .gate_corrupt_bytes));
    try t.expectEqual(@as(u64, 1), failed.result.reasons[0].detail.count.?);

    // wrong slot layout on the proxy contender
    var bad_bins = fixtures.binaries(8);
    var drift = s.input();
    var arming = s.arming;
    arming.binaries = &bad_bins;
    drift.arming = arming;
    try refreshInputBytes(&drift, &bytes);
    const c1 = try classifyAttempt(t.allocator, drift);
    defer c1.deinit(t.allocator);
    try t.expectEqual(Classification.invalid, c1.result.classification);
    try t.expectEqualStrings(CONTENDER_BUILD_DELTA, c1.result.reasons[0].detail.field.?);
    // a foreign commit
    bad_bins = fixtures.binaries(4);
    bad_bins[0].source_commit = fixtures.other_commit;
    try refreshInputBytes(&drift, &bytes);
    const c2 = try classifyAttempt(t.allocator, drift);
    defer c2.deinit(t.allocator);
    try t.expectEqualStrings("source_commit", c2.result.reasons[0].detail.field.?);
    // Debug versus ReleaseFast, a different zig binary, and evidence capacity are fingerprint drift
    bad_bins = fixtures.binaries(4);
    bad_bins[1].toolchain.optimize = .Debug;
    try refreshInputBytes(&drift, &bytes);
    const c3 = try classifyAttempt(t.allocator, drift);
    defer c3.deinit(t.allocator);
    try t.expectEqual(Classification.invalid, c3.result.classification);
    try t.expectEqualStrings("optimize", c3.result.reasons[0].detail.field.?);
    try t.expectEqualStrings("bench", c3.result.reasons[0].detail.actor_id.?);
    bad_bins = fixtures.binaries(4);
    bad_bins[0].toolchain.zig_binary_sha256 = sha256Hex("zig-0.16.1");
    try refreshInputBytes(&drift, &bytes);
    const c3b = try classifyAttempt(t.allocator, drift);
    defer c3b.deinit(t.allocator);
    try t.expectEqualStrings("zig_binary_sha256", c3b.result.reasons[0].detail.field.?);
    bad_bins = fixtures.binaries(4);
    bad_bins[0].sha256 = fixtures.bench_sha;
    try refreshInputBytes(&drift, &bytes);
    const c3hash = try classifyAttempt(t.allocator, drift);
    defer c3hash.deinit(t.allocator);
    try t.expectEqualStrings("binary_sha256", c3hash.result.reasons[0].detail.field.?);
    bad_bins = fixtures.binaries(4);
    bad_bins[0].toolchain.evidence_events = 1024;
    try refreshInputBytes(&drift, &bytes);
    const c3c = try classifyAttempt(t.allocator, drift);
    defer c3c.deinit(t.allocator);
    try t.expectEqualStrings("evidence_events", c3c.result.reasons[0].detail.field.?);
    const other_opts = [_][]const u8{"-Devidence=false"};
    bad_bins = fixtures.binaries(4);
    bad_bins[0].toolchain.base_build_options = &other_opts;
    try refreshInputBytes(&drift, &bytes);
    const c3d = try classifyAttempt(t.allocator, drift);
    defer c3d.deinit(t.allocator);
    try t.expectEqualStrings("base_build_options", c3d.result.reasons[0].detail.field.?);
    // a non-proxy binary has no slot layout; a proxy without one is missing provenance
    bad_bins = fixtures.binaries(4);
    try t.expect(bad_bins[1].experimental_zc_slots == null);
    bad_bins[0].experimental_zc_slots = null;
    try refreshInputBytes(&drift, &bytes);
    const c3f = try classifyAttempt(t.allocator, drift);
    defer c3f.deinit(t.allocator);
    try t.expect(hasCode(c3f.result.reasons, .provenance_missing_field));
    try t.expectEqualStrings(CONTENDER_BUILD_DELTA, c3f.result.reasons[0].detail.path.?);

    // Omitting the proxy/bench fingerprint does not evade cohort checks.
    arming = s.arming;
    arming.binaries = &.{};
    drift = s.input();
    drift.arming = arming;
    try refreshInputBytes(&drift, &bytes);
    const missing_bins = try classifyAttempt(t.allocator, drift);
    defer missing_bins.deinit(t.allocator);
    try t.expectEqual(Classification.invalid, missing_bins.result.classification);
    try t.expect(hasCode(missing_bins.result.reasons, .provenance_cohort_mismatch));
    try t.expectEqualStrings("binary_missing", missing_bins.result.reasons[0].detail.field.?);

    // effective config drift (zerocopy threshold and B4 idle timeout) is invalid
    arming = s.arming;
    arming.effective_config.zerocopy_min = 32768;
    arming.effective_config.idle_timeout_s = 0;
    drift = s.input();
    drift.arming = arming;
    try refreshInputBytes(&drift, &bytes);
    const c4 = try classifyAttempt(t.allocator, drift);
    defer c4.deinit(t.allocator);
    try t.expectEqual(Classification.invalid, c4.result.classification);
    try t.expectEqualStrings("zerocopy_min", c4.result.reasons[0].detail.field.?);
    try t.expectEqualStrings("idle_timeout_s", c4.result.reasons[1].detail.field.?);

    // raw artifact modified after collected: recomputed hash diverges
    var mutated = s.input();
    var changed = s.artifact;
    changed.content = fixtures.a8Text("0");
    mutated.artifacts = &.{ changed, s.buffers.artifacts[1] };
    const c5 = try classifyAttempt(t.allocator, mutated);
    defer c5.deinit(t.allocator);
    try t.expectEqual(Classification.invalid, c5.result.classification);
    try t.expect(hasCode(c5.result.reasons, .provenance_artifact_hash_mismatch));

    // producer from another boot
    var foreign = s.input();
    var other_boot = s.artifact;
    other_boot.boot_id = "00000000-0000-4000-8000-00000000dead";
    foreign.artifacts = &.{ other_boot, s.buffers.artifacts[1] };
    const c6 = try classifyAttempt(t.allocator, foreign);
    defer c6.deinit(t.allocator);
    try t.expect(hasCode(c6.result.reasons, .provenance_boot_id_mismatch));

    // arming reached but arming.json missing; identity assigned but not observed
    var missing = s.input();
    missing.arming = null;
    missing.arming_bytes = null;
    try refreshInputBytes(&missing, &bytes);
    const c7 = try classifyAttempt(t.allocator, missing);
    defer c7.deinit(t.allocator);
    try t.expect(hasCode(c7.result.reasons, .harness_arming_missing));
    try t.expect(c7.result.inputs.arming_sha256 == null);
    arming = s.arming;
    const proxy_only = [_]Actor{fixtures.actors[0]};
    arming.actors = &proxy_only;
    var unobserved = s.input();
    unobserved.arming = arming;
    try refreshInputBytes(&unobserved, &bytes);
    const c8 = try classifyAttempt(t.allocator, unobserved);
    defer c8.deinit(t.allocator);
    try t.expect(hasCode(c8.result.reasons, .provenance_actor_identity_mismatch));
}

test "classifier: proxy process.json run_id must reconcile with the observed proxy identity" {
    var slugs: [128]u8 = undefined;
    const bins = fixtures.binaries(4);
    var s = try Scenario.init(t.allocator, &slugs, &bins, fixtures.a8Text("0"));
    defer s.deinit(t.allocator);
    var bytes: TestInputBytes = undefined;
    // different run_id in process.json than the arming record observed
    var other = s.buffers.artifacts[1];
    other.content = fixtures.process_json_other;
    var refs = s.buffers.refs;
    refs[1].sha256 = sha256Hex(other.content);
    refs[1].bytes = other.content.len;
    other.ref = refs[1];
    var ms = s.milestones;
    ms[4].raw_artifacts = &refs;
    var in = s.input();
    in.milestones = &ms;
    in.artifacts = &.{ s.artifact, other };
    try refreshInputBytes(&in, &bytes);
    const c1 = try classifyAttempt(t.allocator, in);
    defer c1.deinit(t.allocator);
    try t.expectEqual(Classification.invalid, c1.result.classification);
    try t.expect(hasCode(c1.result.reasons, .provenance_actor_identity_mismatch));
    try t.expectEqualStrings("proxy", c1.result.reasons[0].detail.actor_id.?);
    try t.expectEqualStrings(fixtures.proxy_run_id, c1.result.reasons[0].detail.expected.?);
    // the proxy could not read its own identity: unestablished, not invalid
    other.content = fixtures.process_json_no_id;
    refs[1].sha256 = sha256Hex(other.content);
    refs[1].bytes = other.content.len;
    other.ref = refs[1];
    in.artifacts = &.{ s.artifact, other };
    try refreshInputBytes(&in, &bytes);
    const c2 = try classifyAttempt(t.allocator, in);
    defer c2.deinit(t.allocator);
    try t.expectEqual(Classification.unestablished, c2.result.classification);
    try t.expectEqualStrings("process.json.run_id", c2.result.reasons[0].detail.path.?);
    // no process.json collected at all for an actor with an observed identity
    const rr_only = [_]ArtifactRef{s.artifact.ref};
    ms[4].raw_artifacts = &rr_only;
    in.artifacts = &.{s.artifact};
    try refreshInputBytes(&in, &bytes);
    const c3 = try classifyAttempt(t.allocator, in);
    defer c3.deinit(t.allocator);
    try t.expectEqual(Classification.unestablished, c3.result.classification);
    try t.expectEqualStrings("process.json", c3.result.reasons[0].detail.path.?);
    // this reconciliation is not evidence: no evidence entry mentions it
    try t.expectEqual(@as(usize, 1), c3.result.evidence.len);

    // Omitting the proxy actor cannot make process reconciliation optional.
    var no_proxy = s.input();
    var no_proxy_arming = s.arming;
    const generators = [_]Actor{ fixtures.actors[1], fixtures.actors[2] };
    no_proxy_arming.actors = &generators;
    no_proxy.arming = no_proxy_arming;
    try refreshInputBytes(&no_proxy, &bytes);
    const c4 = try classifyAttempt(t.allocator, no_proxy);
    defer c4.deinit(t.allocator);
    try t.expectEqual(Classification.invalid, c4.result.classification);
    var found_proxy_missing = false;
    for (c4.result.reasons) |r| if (r.code == .provenance_missing_field and r.detail.path != null and std.mem.eql(u8, r.detail.path.?, "arming.actors.proxy")) {
        found_proxy_missing = true;
    };
    try t.expect(found_proxy_missing);
}

test "classifier: aborts follow their causal code; unarmed A8 is invalid; unfinished attempts are refused" {
    var slugs: [128]u8 = undefined;
    const bins = fixtures.binaries(4);
    var s = try Scenario.init(t.allocator, &slugs, &bins, fixtures.a8_v2);
    defer s.deinit(t.allocator);
    var bytes: TestInputBytes = undefined;
    const unarmed = try classifyAttempt(t.allocator, s.input());
    defer unarmed.deinit(t.allocator);
    try t.expectEqual(Classification.invalid, unarmed.result.classification);
    try t.expectEqual(EvidenceState.absent, unarmed.result.evidence[0].state);
    try t.expect(hasCode(unarmed.result.reasons, .harness_verifier_not_armed));

    var partial = s.input();
    partial.milestones = s.milestones[0..3];
    try refreshInputBytes(&partial, &bytes);
    try t.expectError(error.AttemptNotTerminal, classifyAttempt(t.allocator, partial));
    var mismatch = s.input();
    mismatch.manifest_bytes = "{}\n";
    try t.expectError(error.TypedBytesMismatch, classifyAttempt(t.allocator, mismatch));

    // harness abort (affinity refused) is invalid
    var harness_ms = [_]Milestone{ s.milestones[0], s.milestones[1], fixtures.aborted(s.manifest.attempt, 2, .harness_affinity_failed, .{ .actor_id = "proxy", .expected = "0", .actual = "0-7" }) };
    harness_ms[2].detail = "preflight: affinity refused";
    var aborted = s.input();
    aborted.milestones = &harness_ms;
    aborted.artifacts = &.{};
    try refreshInputBytes(&aborted, &bytes);
    const c = try classifyAttempt(t.allocator, aborted);
    defer c.deinit(t.allocator);
    try t.expectEqual(Classification.invalid, c.result.classification);
    try t.expectEqual(ReasonCode.harness_affinity_failed, c.result.reasons[0].code);
    try t.expectEqualStrings("0-7", c.result.reasons[0].detail.actual.?);
    try t.expect(hasCode(c.result.reasons, .note_attempt_aborted));
    try t.expectEqualStrings("preflight: affinity refused", c.result.reasons[1].detail.path.?);
    try t.expectEqual(@as(usize, 0), c.result.evidence.len);
    try t.expectEqual(@as(usize, 0), c.result.inputs.raw_artifacts.len);

    // environment abort (required probe unavailable) is unestablished, not invalid
    const probe_ms = [_]Milestone{ s.milestones[0], fixtures.aborted(s.manifest.attempt, 1, .arming_probe_unavailable, .{ .path = "/proc/self/status", .field = "VmLck" }) };
    var probe = s.input();
    probe.milestones = &probe_ms;
    probe.arming = null;
    probe.arming_bytes = null;
    probe.artifacts = &.{};
    try refreshInputBytes(&probe, &bytes);
    const p = try classifyAttempt(t.allocator, probe);
    defer p.deinit(t.allocator);
    try t.expectEqual(Classification.unestablished, p.result.classification);
    try t.expectEqual(ReasonCode.arming_probe_unavailable, p.result.reasons[0].code);
    try t.expect(hasCode(p.result.reasons, .note_attempt_aborted));
    try t.expect(!hasCode(p.result.reasons, .harness_arming_missing));

    // a repair attempt records its structured supersession as a note only
    var retry = s.input();
    var m2 = s.manifest;
    m2.attempt.attempt_no = 2;
    m2.supersession = fixtures.supersession(1, .invalid, false, &fixtures.retry_causes);
    retry.manifest = m2;
    var ms2 = fixtures.lifecycle(m2.attempt, &s.buffers.refs);
    retry.milestones = &ms2;
    var a2 = s.arming;
    a2.attempt = m2.attempt;
    retry.arming = a2;
    try refreshInputBytes(&retry, &bytes);
    const r = try classifyAttempt(t.allocator, retry);
    defer r.deinit(t.allocator);
    try t.expect(hasCode(r.result.reasons, .note_supersedes_attempt));
    try t.expectEqual(@as(u64, 1), r.result.reasons[0].detail.count.?);
    try t.expectEqualStrings("harness_repair", r.result.reasons[0].detail.field.?);
    try t.expectEqual(Classification.invalid, r.result.classification); // still v2 output: unarmed
}
