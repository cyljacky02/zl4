//! A2: kernel charged pages (§3, "Kernel charged pages").
//!
//! The collector's descriptor names three raw artifacts inside the judged
//! attempt's collected inventory, exactly the three `bench/kernel/attempt.py`
//! publishes as the authority over one accounting attempt: `terminal.json`,
//! the hash-bound terminal marker; `attempt-material.json`, the record it
//! binds; and `child-ledger-result.json`, the correlated child/kernel
//! reconciliation. Those three stay keyless raw evidence; only the descriptor
//! claims the key, exactly as A3's descriptor does over the two FIN exports,
//! A6's over the archive and A5's over the interval journals.
//!
//! The hash chain is checked end to end and it is the producer's own:
//! `terminal.material_sha256` must be the material reference's collected
//! digest, and `material.artifacts["child-ledger-result.json"]` must be the
//! ledger reference's. Neither digest is recomputed from a path this verifier
//! chose -- both are the digests the attempt froze at `collected`, resolved
//! through `AttemptContext.resolve`, so a descriptor naming a file that is not
//! in the inventory resolves to nothing at all.
//!
//! What is restated here, and from where. `attempt.read_terminal`
//! (`bench/kernel/attempt.py:768`) is the reader the kernel tool's own README
//! requires every consumer to use, and `attempt.classify` (`:740`) is the
//! function whose result a terminal must agree with. Both are restated below
//! over the frozen inventory rather than over a live archive directory: a
//! terminal that disagrees with its own material's causes, that claims a
//! completion its causes contradict, or that carries a cause kind the
//! producer's own closed set does not contain, is the producer contradicting
//! itself and is `malformed`. The correlation classes of
//! `ledger.reconcile_child` are restated at the level of the published result:
//! the expected nonce, the reconciliation status, the named binding class, the
//! kernel context identity, and the synchronous/asynchronous release split.
//!
//! What is deliberately **not** restated: `ledger.reconcile`'s event grammar.
//! Re-deriving `charged_pages`, `released_pages` and `refusal_count` from the
//! retained events is the only way those totals could ever be admitted, and
//! this verifier admits none of them, because §3 makes the whole class
//! conditional on a version-matched account/release probe and
//! `bench/kernel/` publishes `live_qualified: false` and
//! `acceptance: "not-established"` on every terminal it can write. Restating
//! four hundred lines of event algebra that cannot change this verdict would
//! add a fifth copy of the restated-producer-grammar drift risk for no verdict
//! value. It is recorded in `bench/EVIDENCE.md` as the first work owed here
//! when a live-qualified probe exists, and until then no aggregate the
//! producer derived is read at all -- not even to report it.
//!
//! What this establishes, therefore, is a chain and a scope, and then it
//! refuses. It is not a scaffold: an artifact whose chain breaks, whose
//! terminal contradicts its material, or whose reconciliation contradicts its
//! own correlation classes is rejected here on its own evidence, and would be
//! rejected identically once a qualified probe existed.
//!
//! The refusal is unconditional **by construction, and stays fail-closed if
//! the producer's posture ever changes**. A terminal that claimed
//! `live_qualified: true` or an acceptance other than `not-established` is
//! `malformed` here, not admitted: this verifier has no rules for judging a
//! live-qualified accounting attempt, so the honest answer to one is that it
//! cannot read it, and the registry records `admits_present = false` behind
//! that. Reaching `present` on this key needs three things that do not exist
//! yet, in this order: a version-matched account/release probe archived to
//! §3's standard, `ledger.reconcile`'s event grammar restated here so the
//! totals are re-derived rather than read, and a decision about which of
//! those totals are complete negatives carried as counts. None of them is
//! prepared for by a branch here, deliberately: a half-written admission path
//! is the thing this project's review record names as a defect class.
//!
//! What this does NOT establish, first: that any charged page was observed.
//! §3 requires a version-matched kernel trace or BPF probe over the
//! notification account and final unaccount paths, validated with a
//! known-length synthetic send, with its source, attach points, kernel config
//! and symbol availability archived. `bench/kernel/README.md` states that no
//! live-qualified source/site profile is supplied and that these tools never
//! publish contract `pass`. Until one is, `a2.charged_pages` is refused with
//! `qualification_gap` after the chain is checked, and a row without charged
//! pages is not promotion evidence (§3).
//!
//! What this does NOT establish, second: that the accounting describes the
//! judged subject. The kernel tool's ledger is correlated to one child process
//! -- its `--selftest-child`, whose whole purpose is the known-length
//! synthetic send §3 calls for -- and `reconcile_child` binds every
//! synchronous event to that child's verified PID/TID lifetime. A row whose
//! A2 subject is the proxy is asking about the proxy's notifications. So the
//! correlated child identity is required to be a process the arming record
//! attributes to the judged subject actor, on this host's boot, running the
//! binary the collector observed off that actor's own live process image.
//! Evidence scoped to any other process is refused with `subject_scope_gap`
//! rather than quietly credited to the subject.
//!
//! What this does NOT establish, third: source authentication. The kernel
//! tool's own README is explicit that correlation is not source
//! authentication and that its samples carry neither the attempt nonce nor a
//! process start time. The `attempt_id` bound below is the value an operator
//! passed to `--attempt-id`, and the producer has no rule of its own about
//! what that value must be. Requiring it to be this attempt's rendered
//! identity is therefore **an obligation this consumer states**, not one the
//! producer already meets: a kernel accounting attempt run for a row must be
//! given that row attempt's `<run_id>/<row_id>/<attempt_no>`, or its ledger
//! is not this row's. It stops a ledger captured for another row from being
//! joined onto this one, and it remains a declaration rather than an
//! observation. It is checked because an unchecked declaration is worse, not
//! because it authenticates anything.
//!
//! What this does NOT establish, fourth: that the probe covered anything
//! beyond the child. §3 also wants the distinct `SEND_ZC` and `SENDMSG_ZC`
//! accounting behaviour per kernel cell, opcode coverage proven by submission
//! rather than by a config label, and the charged-page event total reconciled
//! against the final live notification set. Those live in the event grammar
//! this verifier does not restate, and none of them is claimed here.
//!
//! Retained duplication, deliberate and enumerated in `bench/EVIDENCE.md`:
//! the terminal and classification rules below restate `read_terminal` and
//! `classify`, and the correlation-class rules restate part of
//! `reconcile_child`. Those are the producer's own consumers, run before the
//! archive was frozen and not published in it, so a verifier that read their
//! conclusions would be reading a self-reported aggregate. This is the fifth
//! instance of that class in this tree.
//!
//! Borrowed storage, measured against a real archive produced by the
//! producer's own pipeline (`bench/kernel/test_attempt_pipeline.py`'s full
//! orchestration over the fixed seven-recipe program in `attempt.RECIPES`) and
//! asserted in `bench/validation_a2_test.zig`: one 16,384-byte descriptor
//! window, one 4,096-byte terminal window (that archive's terminal is 298
//! bytes), one 262,144-byte material window (9,017 bytes), and, from the
//! bounded arena, one 1,048,576-byte ledger-result window (260,162 bytes).
//! The three sources are read through windows rather than streamed because
//! all three are bounded by the producer's fixed recipe program rather than by
//! row scale; a source that exceeds its window is reported with a stated gap
//! and is never judged over a truncated prefix.
const std = @import("std");
const m = @import("validation_manifest.zig");

/// The collector's descriptor. Bounded, so the parser's arena is bounded.
pub const descriptor_limit = 16384;
/// `terminal.json`: eight fixed fields plus one typed cause per recorded
/// failure. `attempt.finalize` writes no collection larger than that list.
pub const terminal_limit = 4096;
/// `attempt-material.json`: the attempt record plus one digest per retained
/// archive file. The measured archive retains `retained_artifacts` of them,
/// which is the scale the test fixture's own map is built at.
pub const material_limit = 262144;
/// Retained archive files the measured attempt's material named. Stated as a
/// count rather than a bound: the material window is what bounds the map, and
/// this is the figure that window was sized against.
pub const retained_artifacts = 73;
/// `child-ledger-result.json`: the correlated reconciliation, including the
/// retained event list and the raw samples it joins. Bounded by
/// `attempt.RECIPES`, a fixed seven-recipe program, not by row scale.
pub const ledger_limit = 1048576;

pub const schema = "zl4-a2-accounting";
/// The archive-local names `bench/kernel/attempt.py` fixes. They are constants
/// of the producer's grammar, not descriptor fields: `finalize` keys its
/// `artifacts` map by bare file name, and a descriptor that could choose those
/// keys could choose which digest each ref is checked against.
pub const ledger_name = "child-ledger-result.json";
pub const material_name = "attempt-material.json";
pub const terminal_name = "terminal.json";

pub const binary_binding_gap: m.AdmissionGap = .{ .text = "no retained actor-to-observed-binary binding for the judged A2 subject (arming.actors.executable absent, unresolved or contradicted)", .class = .unestablished };
pub const source_bound_gap: m.AdmissionGap = .{ .text = "a source the descriptor names exceeds the bounded window this verifier reads it through", .class = .analyzer_limit };
pub const attempt_incomplete_gap: m.AdmissionGap = .{ .text = "the kernel accounting attempt did not complete: its own terminal records typed causes, so it established no charged-page accounting to judge", .class = .unestablished };
pub const subject_scope_gap: m.AdmissionGap = .{ .text = "the reconciled charged-page accounting is scoped to a process the arming record does not attribute to the judged subject actor, so it establishes no charged pages for this actor", .class = .unestablished };
pub const qualification_gap: m.AdmissionGap = .{ .text = "the kernel accounting attempt publishes no live qualification (live_qualified false, acceptance not-established), so §3's version-matched account/release probe is unestablished and the retained totals are not charged-page evidence", .class = .unestablished };

/// The collector's A2 descriptor. It asserts nothing about accounting; the
/// three files it names carry the producer's own terminal authority.
pub const Bundle = struct {
    schema: []const u8,
    schema_version: u32,
    attempt: m.AttemptId,
    /// The hash-bound terminal marker and the material record it binds.
    terminal: m.ArtifactRef,
    material: m.ArtifactRef,
    /// The correlated child/kernel reconciliation the material binds in turn.
    child_ledger: m.ArtifactRef,
};

/// Reading one bounded source. `Unbounded` is a stated gap, not a defect in
/// the artifact: the producer wrote more than this verifier reads, and a
/// judgment over the prefix would be a judgment over an obligation nobody
/// stated. It carries its own variant rather than sharing `Malformed` so that
/// a later change cannot report one as the other.
const BoundedError = error{ Malformed, Unbounded };

// ---------------------------------------------------------------------------
// the producer's documents
// ---------------------------------------------------------------------------

/// One typed attempt cause, exactly the three fields
/// `AttemptContext.fail` writes. Parsed closed: a fourth field would be a
/// producer this verifier does not know how to judge.
const Cause = struct {
    kind: []const u8,
    stage: []const u8,
    detail: []const u8,

    fn eql(self: Cause, other: Cause) bool {
        return std.mem.eql(u8, self.kind, other.kind) and
            std.mem.eql(u8, self.stage, other.stage) and
            std.mem.eql(u8, self.detail, other.detail);
    }
};

/// `attempt.finalize`'s terminal marker. Parsed closed, because it is a fixed
/// document with exactly these fields; an unknown field in it is a producer
/// this verifier has not been taught to read, not a diagnostic to skip.
const Terminal = struct {
    version: u32,
    attempt_nonce: []const u8,
    material_sha256: []const u8,
    status: []const u8,
    causes: []const Cause,
    attempt_complete: bool,
    live_qualified: bool,
    acceptance: []const u8,
};

/// The attempt record `finalize` hashes into the terminal.
///
/// `ignore_unknown_fields` is on here and on the ledger result below, and only
/// on them: both carry per-phase diagnostic fields (`perf_pid`,
/// `collector_sources`, `runtime_build_id`, the raw sample list) that are no
/// part of this judgment and that differ by which phase the attempt reached.
/// Every field judged here is named and required, except the two the producer
/// writes only once the accounting phase starts.
const Material = struct {
    attempt_nonce: []const u8,
    causes: []const Cause,
    artifacts: std.json.ArrayHashMap([]const u8),
    attempt_complete: bool,
    authoritative: bool,
    live_qualified: bool,
    /// Set only when `reconcile_child` returned a reconciliation.
    child_reconciled: bool = false,
    /// Written by `run_selftest_attempt`, so absent on an attempt that failed
    /// before the accounting phase. Required once the attempt claims
    /// completion.
    attempt_id: ?[]const u8 = null,
    profile_sha256: ?[]const u8 = null,
};

const Exe = struct { device: u64, inode: u64, sha256: []const u8 };

/// The child process incarnation `reconcile_child` bound every synchronous
/// kernel event to.
const ChildIdentity = struct {
    pid: u32,
    tid: u32,
    starttime: u64,
    boot_id: []const u8,
    exe: Exe,
    spawn_ns: u64,
    operation_start_ns: u64,
    exit_ns: u64,
};

const Correlation = struct {
    identity: ChildIdentity,
    attempt_id: []const u8,
    profile_sha256: []const u8,
    capture_end_ns: u64,
};

/// `ledger.reconcile_child`'s published result. Only its correlation classes
/// are read; the event algebra under `operations` is skipped, not judged.
const LedgerResult = struct {
    status: []const u8,
    live_qualified: bool,
    errors: []const []const u8,
    expected_nonce: []const u8,
    every_event_in_child_context: bool,
    external_release_contexts: []const std.json.Value,
    correlation: Correlation,
    /// Named only on a completed reconciliation.
    child_binding: ?[]const u8 = null,
};

/// The one binding class `reconcile_child` may publish. `reconcile_operations`
/// publishes `unbound-algebra-only` and the kernel README states it can never
/// return `child_reconciled`; a result carrying the algebra's class under the
/// reconciliation's status is the producer contradicting itself.
const child_binding_class = "parent-channel-process-lifetime-correlation";
const reconciled_status = "child_reconciled";

// ---------------------------------------------------------------------------
// the producer's classification, restated
// ---------------------------------------------------------------------------

const CauseClass = enum { invalid, unestablished, gate };

/// `attempt.CauseKind`, closed. A kind outside it is what `classify`'s own
/// `require(kinds <= {k.value for k in CauseKind})` refuses.
fn causeClass(kind: []const u8) ?CauseClass {
    const table = [_]struct { kind: []const u8, class: CauseClass }{
        .{ .kind = "implementation_defect", .class = .invalid },
        .{ .kind = "observation_incomplete", .class = .invalid },
        .{ .kind = "cleanup_incomplete", .class = .invalid },
        .{ .kind = "environment_blocked", .class = .unestablished },
        .{ .kind = "qualification_missing", .class = .unestablished },
        .{ .kind = "child_image_unavailable", .class = .unestablished },
        .{ .kind = "child_qualification_missing", .class = .unestablished },
        .{ .kind = "child_launch_unavailable", .class = .unestablished },
        .{ .kind = "gate_violation", .class = .gate },
    };
    for (table) |entry| if (std.mem.eql(u8, entry.kind, kind)) return entry.class;
    return null;
}

/// `attempt.classify`, restated: invalid takes precedence over unestablished,
/// which takes precedence over a gate violation, and no cause at all is
/// unestablished rather than a pass. Null means a cause kind the producer's
/// own closed set does not contain.
fn classify(causes: []const Cause) ?[]const u8 {
    var invalid = false;
    var unestablished = false;
    var gate = false;
    for (causes) |cause| switch (causeClass(cause.kind) orelse return null) {
        .invalid => invalid = true,
        .unestablished => unestablished = true,
        .gate => gate = true,
    };
    if (invalid) return "invalid";
    if (unestablished) return "unestablished";
    if (gate) return "failed";
    return "unestablished";
}

fn isLowerHex(text: []const u8, len: usize) bool {
    if (text.len != len) return false;
    for (text) |c| if (!(c >= '0' and c <= '9') and !(c >= 'a' and c <= 'f')) return false;
    return true;
}

// ---------------------------------------------------------------------------
// provenance
// ---------------------------------------------------------------------------

/// The arming record's entry for `actor_id`, or null when it is absent or
/// declared more than once.
fn actor(arming: m.Arming, actor_id: []const u8) ?m.Actor {
    var found: ?m.Actor = null;
    for (arming.actors) |a| if (std.mem.eql(u8, a.actor_id, actor_id)) {
        if (found != null) return null;
        found = a;
    };
    return found;
}

/// A source named by the descriptor: retained without claiming any key. Only
/// the descriptor claims a key.
fn sourceRole(ref: m.ArtifactRef, producer: []const u8, domain: m.ClockDomain) bool {
    return ref.clock_domain == domain and ref.role == .evidence and
        ref.evidence_keys.len == 0 and ref.subject_actor_ids.len == 1 and
        std.mem.eql(u8, ref.subject_actor_ids[0], "collector") and
        std.mem.eql(u8, ref.producer_actor_id, producer);
}

fn readBounded(source: m.ArtifactInput, buffer: []u8) BoundedError![]const u8 {
    var reader = source.open() catch return error.Malformed;
    // The close is a check, not only a release, and `artifact_reader.bounded`
    // is what performs it: it calls `try reader.close()` on both of its
    // success paths, so a source that changed under this verifier surfaces as
    // an error from the call below rather than being swallowed. The defer
    // below is therefore **not** the close check -- `Reader.close` is
    // idempotent, so on a success path it does nothing at all. It exists only
    // to release a reader that `bounded` left open, which is the
    // `FileTooLarge` path.
    defer reader.close() catch {};
    return m.artifact_reader.bounded(&reader, buffer) catch |err| switch (err) {
        error.FileTooLarge => error.Unbounded,
        else => error.Malformed,
    };
}

// ---------------------------------------------------------------------------
// admission
// ---------------------------------------------------------------------------

/// `attempt.read_terminal`, restated over the frozen inventory.
///
/// `read_terminal` re-reads the archive directory and rehashes the material
/// and every artifact it names. Here both digests are the ones the attempt
/// froze at `collected`, so the equalities below are the same bindings read
/// through the inventory instead of the filesystem. The publication-lock and
/// `terminal.pending` conditions have no counterpart: a pending publication is
/// a live-archive state, and an attempt whose terminal was never published has
/// no terminal artifact to collect.
fn checkTerminal(terminal: Terminal, material: Material, bundle: Bundle) bool {
    if (terminal.version != 1) return false;
    if (!isLowerHex(terminal.attempt_nonce, 32)) return false;
    if (!std.mem.eql(u8, terminal.attempt_nonce, material.attempt_nonce)) return false;
    // The hash chain, read off the collected inventory.
    if (!std.mem.eql(u8, terminal.material_sha256, bundle.material.sha256.slice())) return false;
    const digest = material.artifacts.map.get(ledger_name) orelse return false;
    if (!std.mem.eql(u8, digest, bundle.child_ledger.sha256.slice())) return false;
    // `finalize` excludes its own material and the terminal files from the
    // map it writes. A map that names either is not a map that function wrote.
    if (material.artifacts.map.get(material_name) != null) return false;
    if (material.artifacts.map.get(terminal_name) != null) return false;
    var entries = material.artifacts.map.iterator();
    while (entries.next()) |entry| {
        const name = entry.key_ptr.*;
        // `Path(name).name == name`: the map keys bare archive file names.
        if (name.len == 0 or std.mem.indexOfAny(u8, name, "/\\") != null) return false;
        if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
        if (!isLowerHex(entry.value_ptr.*, 64)) return false;
    }
    // The terminal's classification must be the one its own causes produce,
    // and its causes must be the material's causes.
    const status = classify(terminal.causes) orelse return false;
    if (!std.mem.eql(u8, terminal.status, status)) return false;
    if (terminal.causes.len != material.causes.len) return false;
    for (terminal.causes, material.causes) |a, b| if (!a.eql(b)) return false;
    // The two constants the kernel tool can never publish otherwise.
    if (terminal.live_qualified) return false;
    if (!std.mem.eql(u8, terminal.acceptance, "not-established")) return false;
    // Completion is exactly "no cause and the child reconciled".
    const complete = terminal.causes.len == 0 and material.child_reconciled;
    if (terminal.attempt_complete != complete) return false;
    // The material always says so about itself, and never claims authority.
    if (material.attempt_complete or material.authoritative or material.live_qualified) return false;
    return true;
}

/// `ledger.reconcile_child`'s correlation classes, restated over its published
/// result. The event algebra it also computes is not read here.
fn checkLedger(ledger: LedgerResult, terminal: Terminal, material: Material, attempt_id: []const u8) bool {
    // The nonce the caller was required to state explicitly, joined to the
    // terminal authority over the same attempt.
    if (!std.mem.eql(u8, ledger.expected_nonce, terminal.attempt_nonce)) return false;
    // A completed attempt reconciled; anything else contradicts the terminal.
    if (!std.mem.eql(u8, ledger.status, reconciled_status)) return false;
    if (ledger.errors.len != 0) return false;
    const binding = ledger.child_binding orelse return false;
    if (!std.mem.eql(u8, binding, child_binding_class)) return false;
    // The module never publishes live qualification, at either level.
    if (ledger.live_qualified) return false;
    // The synchronous/asynchronous release split: a release observed outside
    // the child's own context is retained as an external context and is
    // exactly what clears the whole-context flag. The two may not disagree.
    if (ledger.every_event_in_child_context != (ledger.external_release_contexts.len == 0)) return false;
    // Foreign kernel context: the reconciliation's own context must be the
    // material's, and both must be this attempt's declared identity.
    const profile = material.profile_sha256 orelse return false;
    if (!isLowerHex(profile, 64)) return false;
    if (!std.mem.eql(u8, ledger.correlation.profile_sha256, profile)) return false;
    const declared = material.attempt_id orelse return false;
    if (!std.mem.eql(u8, ledger.correlation.attempt_id, declared)) return false;
    if (!std.mem.eql(u8, declared, attempt_id)) return false;
    const id = ledger.correlation.identity;
    // `reconcile_child`'s own process-incarnation and lifetime requirements.
    if (id.pid == 0 or id.tid == 0 or id.starttime == 0) return false;
    if (id.pid != id.tid) return false;
    if (!isLowerHex(id.exe.sha256, 64)) return false;
    if (!(id.spawn_ns <= id.operation_start_ns and id.operation_start_ns <= id.exit_ns and
        id.exit_ns <= ledger.correlation.capture_end_ns)) return false;
    return true;
}

/// Is the correlated accounting scoped to the judged subject's own process?
fn scopedToSubject(arming: m.Arming, subject: m.Actor, image: m.ObservedBinary, id: ChildIdentity) bool {
    if (!std.mem.eql(u8, id.boot_id, arming.host.boot_id)) return false;
    const pid = subject.pid orelse return false;
    if (id.pid != pid) return false;
    var owned = false;
    for (subject.tids) |tid| owned = owned or tid == id.tid;
    if (!owned) return false;
    // The image the accounting ran must be the image the collector observed
    // off this actor's own live process, resolved to an arming binary.
    return std.mem.eql(u8, id.exe.sha256, image.sha256.slice());
}

/// §3: notification pages charged and released by the kernel.
pub fn verify(input: m.VerifyInput) m.VerifyOutcome {
    const context = input.context orelse return .{ .state = .unverifiable, .admission_gap = m.context_gap };
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var descriptor_buffer: [descriptor_limit]u8 = undefined;
    const descriptor = readBounded(input.artifact, &descriptor_buffer) catch |err| switch (err) {
        error.Unbounded => return .{ .state = .unverifiable, .admission_gap = source_bound_gap },
        error.Malformed => return .{ .state = .malformed },
    };
    const bundle = m.parseStrictLeaky(Bundle, a, descriptor, schema) catch return .{ .state = .malformed };
    if (!bundle.attempt.eql(context.manifest.attempt)) return .{ .state = .mismatched };

    const subject = actor(context.arming, input.subject_actor_id) orelse return .{ .state = .mismatched };
    // The descriptor is the collector's; a producer under test does not write
    // the file that pairs its own evidence.
    const collector = actor(context.arming, input.artifact.ref.producer_actor_id) orelse return .{ .state = .mismatched };
    if (!std.mem.eql(u8, collector.role, "collector")) return .{ .state = .mismatched };
    const refs = [_]m.ArtifactRef{ bundle.terminal, bundle.material, bundle.child_ledger };
    // The terminal marker carries no timestamp at all; the material and the
    // reconciliation carry CLOCK_MONOTONIC observation times.
    const domains = [_]m.ClockDomain{ .none, .monotonic, .monotonic };
    for (refs, domains, 0..) |ref, domain, i| {
        if (!sourceRole(ref, collector.actor_id, domain)) return .{ .state = .mismatched };
        if (std.mem.eql(u8, ref.path, input.artifact.ref.path)) return .{ .state = .mismatched };
        for (refs[0..i]) |prior| if (std.mem.eql(u8, prior.path, ref.path)) return .{ .state = .mismatched };
    }

    // What actually executed. Unlike A5, this is required unconditionally: the
    // scope check below asks whether the accounting ran in the subject's own
    // process, and the only admissible answer to "running what" is the hash
    // the collector read off that actor's live process image. An attempt whose
    // bindings do not resolve is refused before a context exists; this
    // verifier re-establishes its own precondition rather than inheriting that
    // gate, and reports the gap if it is ever reached.
    const image = m.resolveExecutable(context.arming, subject) orelse
        return .{ .state = .unverifiable, .admission_gap = binary_binding_gap };

    const terminal_input = context.resolve(bundle.terminal) catch return .{ .state = .mismatched };
    const material_input = context.resolve(bundle.material) catch return .{ .state = .mismatched };
    const ledger_input = context.resolve(bundle.child_ledger) catch return .{ .state = .mismatched };

    var terminal_buffer: [terminal_limit]u8 = undefined;
    const material_buffer = a.alloc(u8, material_limit) catch return .{ .state = .malformed };
    const terminal_bytes = readBounded(terminal_input, &terminal_buffer) catch |err| switch (err) {
        error.Unbounded => return .{ .state = .unverifiable, .admission_gap = source_bound_gap },
        error.Malformed => return .{ .state = .malformed },
    };
    const material_bytes = readBounded(material_input, material_buffer) catch |err| switch (err) {
        error.Unbounded => return .{ .state = .unverifiable, .admission_gap = source_bound_gap },
        error.Malformed => return .{ .state = .malformed },
    };
    const terminal = std.json.parseFromSliceLeaky(Terminal, a, terminal_bytes, .{}) catch return .{ .state = .malformed };
    const material = std.json.parseFromSliceLeaky(Material, a, material_bytes, .{ .ignore_unknown_fields = true }) catch return .{ .state = .malformed };
    if (!checkTerminal(terminal, material, bundle)) return .{ .state = .malformed };

    // An attempt that recorded a typed cause established no accounting. Its
    // own status already says which class, and §8 keeps those classes apart;
    // what this key owes is the statement that nothing was measured.
    if (!terminal.attempt_complete) return .{ .state = .unverifiable, .admission_gap = attempt_incomplete_gap };

    var attempt_buffer: [128]u8 = undefined;
    const attempt_id = context.manifest.attempt.render(&attempt_buffer) catch return .{ .state = .malformed };
    const ledger_buffer = a.alloc(u8, ledger_limit) catch return .{ .state = .malformed };
    const ledger_bytes = readBounded(ledger_input, ledger_buffer) catch |err| switch (err) {
        error.Unbounded => return .{ .state = .unverifiable, .admission_gap = source_bound_gap },
        error.Malformed => return .{ .state = .malformed },
    };
    const ledger = std.json.parseFromSliceLeaky(LedgerResult, a, ledger_bytes, .{ .ignore_unknown_fields = true }) catch return .{ .state = .malformed };
    if (!checkLedger(ledger, terminal, material, attempt_id)) return .{ .state = .malformed };

    // Whose notifications these are, before what they say about them.
    if (!scopedToSubject(context.arming, subject, image, ledger.correlation.identity))
        return .{ .state = .unverifiable, .admission_gap = subject_scope_gap };

    // Reached only by a complete, self-consistent, subject-scoped attempt: the
    // producer states that it is not live-qualified and that acceptance is not
    // established, so §3's probe is unestablished and no total it retained is
    // charged-page evidence. No aggregate is read, and none is reported.
    return .{ .state = .unverifiable, .admission_gap = qualification_gap };
}

test {
    _ = @import("validation_a2_test.zig");
}
