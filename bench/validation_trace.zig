//! A1 and A4: admission over the proxy's own worker trace (§3, the slot and
//! buffer lifetime trace).
//!
//! Both keys are established from one artifact: the JSONL history
//! `src/evidence.zig`'s `Recorder.serialize` writes. The replay below streams
//! that export a line at a time under a fixed line bound and parses each line
//! into the producer's own `evidence.Record` type, so the admitted fields are
//! exactly the fields the producer declares and the version-1 codec guards.
//! The artifact is never materialized.
//!
//! A1 (`a1.opcode_identity`) admits which send opcode the row actually
//! submitted. `src/tcp.zig:kick` selects `SEND_ZC` or `SENDMSG_ZC` from the
//! chain shape, which is precisely why §6 refuses a configuration label as
//! proof: the opcode is read from the producer's per-send record and compared
//! against the row specification's declared `memlock.opcode`.
//!
//! A4 (`a4.transition_refcount`) admits the per-event connection reference
//! history: every reference acquisition and release carries the post-mutation
//! count, so the replay re-derives the tally and requires the producer's own
//! numbers to agree with it, requires a connection to be freed only at zero
//! references, and refuses any event for a connection generation the producer
//! already freed.
//!
//! What this does NOT establish, first: an independent observation of the
//! kernel. Every field replayed here is the proxy's own record of what it
//! submitted and what it believed its own reference count to be. A producer
//! whose accounting was uniformly wrong is not caught here; what is caught is
//! a producer that contradicts itself and one whose opcode disagrees with the
//! declared row.
//!
//! What this does NOT establish, second: teardown. A connection generation the
//! trace never carries to `connection_free` is not judged here. §8's teardown
//! gate is stated against peer death and a five-second window, neither of
//! which this artifact contains, and ADR-0006 records that a connection with
//! parked zero-copy chains legitimately waits for the kernel to release its
//! pages. Calling the end-of-history live set a gate violation would convert
//! an expected condition into a non-supersedable product failure, so A4
//! admits the transitions it can read and leaves teardown to the collector's
//! own teardown evidence (§4, A6).
//!
//! What this does NOT establish, third: §3's rule that "any notification owed
//! by a completed zero-copy submission must still be observed and released
//! before its slot or buffer is reused". The replay reads the reference tally
//! and the opcode; it does not pair a notification with the slot or buffer it
//! owed, and it does not establish that slots above index 3 were used in an
//! eight-slot row. Page charging and buffer-ownership headroom (§2, §3, A2)
//! are likewise separate obligations with their own evidence; a positive A1 or
//! A4 says nothing about any of them.
//!
//! Retained duplication, deliberate: the structural stream rules below
//! (header placement, per-worker sequence continuity, CLOCK_MONOTONIC
//! non-regression, snapshot placement and pairing, terminal summary
//! reconciliation) restate the rules `bench/evidence.zig`'s offline analyzer
//! applies to the same export. That analyzer reads the whole file into memory
//! and is an operator diagnostic; a verifier may not materialize an artifact,
//! so the rules are reimplemented here under a bound rather than shared. This
//! is a drift risk and is recorded as one in `bench/EVIDENCE.md`.
//!
//! One analyzer rule is deliberately not restated: the analyzer also drives
//! `evidence.OccupancyTracker` over every record and requires no invalid
//! ownership event and an empty final buffer set. That census is §2's arena
//! headroom obligation, it allocates, and it is neither A1's nor A4's subject,
//! so nothing here establishes it and nothing here should be read as having
//! done so.
const std = @import("std");
const m = @import("validation_manifest.zig");
const ev = @import("evidence").evidence;

/// One exported line. Snapshot payloads are the largest; they carry the
/// creator-thread provenance whose subject is B6, not A1 or A4.
pub const line_limit = 8192;
/// Borrowed scratch for one line's typed parse. Bounded, never heap.
pub const parse_scratch = 16384;
/// Connection indices the bounded admission table covers. A trace that
/// allocates an index at or above this is refused with a stated gap; it is
/// never silently truncated to the covered prefix.
pub const connection_table = 4096;
/// The producer's own snapshot topology: `src/evidence.zig::Recorder.serialize`
/// refuses a snapshot reference at or above three, and
/// `src/evidence_linux.zig`'s `Trace` declares exactly two setup attempts plus
/// the worker-thread exit. Both bounds are read from the producer, not chosen
/// here.
pub const snapshot_slots = 3;
pub const setup_attempt_limit = 2;

pub const schema = "zl4-evidence";
pub const schema_version: u32 = 1;

pub const binary_binding_gap: m.AdmissionGap = .{ .text = "no retained actor-to-observed-binary binding for the judged worker-trace producer (arming.actors.executable absent, unresolved or contradicted)", .class = .unestablished };
pub const table_gap: m.AdmissionGap = .{ .text = "worker trace uses a connection index outside the bounded admission table", .class = .analyzer_limit };
pub const no_send_gap: m.AdmissionGap = .{ .text = "the worker trace records no send selection, so no opcode identity is observable", .class = .unestablished };
pub const no_zero_copy_send_gap: m.AdmissionGap = .{ .text = "the row enabled zero-copy but the worker trace records no zero-copy submission, so the declared opcode case was never armed", .class = .unestablished };
pub const no_connection_gap: m.AdmissionGap = .{ .text = "the worker trace records no connection reference transition, so no lifecycle history is observable", .class = .unestablished };
pub const undeclared_opcode_gap: m.AdmissionGap = .{ .text = "the row specification declares no zero-copy opcode for this zero-copy row", .class = .row_spec_incoherent };

const Error = error{Malformed};

// ---------------------------------------------------------------------------
// line shapes
// ---------------------------------------------------------------------------

const Envelope = struct { kind: []const u8 };
const Header = struct { kind: []const u8, schema: []const u8, version: u32, run_id: ?ev.RunId = null };
const EventRow = struct { kind: []const u8, record: ev.Record };
const SummaryRow = struct { kind: []const u8, summary: ev.Summary };
/// Only the snapshot's placement identity and purpose are read here. The rest
/// of its contents are the creator-attestation subject (B6) and are
/// deliberately not interpreted.
const SnapshotRow = struct { kind: []const u8, snapshot: struct { worker: u32, id: u8, purpose: SnapshotPurpose } };
const SnapshotPurpose = enum { setup, exit };

fn parseLine(comptime T: type, scratch: []u8, line: []const u8) Error!T {
    var fba = std.heap.FixedBufferAllocator.init(scratch);
    return std.json.parseFromSliceLeaky(T, fba.allocator(), line, .{ .ignore_unknown_fields = T == SnapshotRow or T == Envelope }) catch return error.Malformed;
}

// ---------------------------------------------------------------------------
// observations
// ---------------------------------------------------------------------------

const Connection = struct {
    generation: u16 = 0,
    refs: u16 = 0,
    /// A generation is bound once its first event is seen; `refs` before that
    /// is not a tally, it is unknown.
    bound: bool = false,
    freed: bool = false,
};

const Observed = struct {
    /// Zero-copy submissions whose opcode was not the row's declared one.
    opcode_violations: u64 = 0,
    /// Zero-copy submissions on a row whose effective configuration disabled
    /// zero-copy: the row's required configuration was not in effect, which
    /// §4's B4 amendment classes `invalid` for the same reason.
    config_violations: u64 = 0,
    /// Zero-copy submissions observed at all. Zero means nothing to admit.
    zc_sends: u64 = 0,
    /// Every send selection, zero-copy or copying.
    sends: u64 = 0,
    /// Events carrying a connection reference transition. Zero means A4 has
    /// no history to admit.
    transitions: u64 = 0,
    dropped: u64 = 0,
    /// Cancellation completions the replay itself found carrying no target
    /// `user_data` (§3), cross-checked against the producer's own tally.
    uncorrelated_cancels: u64 = 0,
    /// The worker reported its own initialization failure; the row was never
    /// carried to a runtime observation.
    init_failed: bool = false,
};

const Replay = union(enum) {
    mismatched,
    /// A bound the verifier cannot cover, reported rather than truncated.
    unbounded,
    observed: Observed,
};

// ---------------------------------------------------------------------------
// provenance
// ---------------------------------------------------------------------------

fn actor(arming: m.Arming, id: []const u8, role: []const u8) ?m.Actor {
    var found: ?m.Actor = null;
    for (arming.actors) |a| if (std.mem.eql(u8, a.actor_id, id)) {
        if (found != null or !std.mem.eql(u8, a.role, role)) return null;
        found = a;
    };
    return found;
}

/// The proxy writes its own trace: the subject, the producer and the artifact's
/// single declared subject are one actor. A trace offered on behalf of another
/// actor is not that actor's evidence, whatever it contains.
fn sourceRole(ref: m.ArtifactRef, subject: []const u8) bool {
    return ref.role == .evidence and ref.clock_domain == .monotonic and
        ref.subject_actor_ids.len == 1 and
        std.mem.eql(u8, ref.subject_actor_ids[0], subject) and
        std.mem.eql(u8, ref.producer_actor_id, subject);
}

const Bound = struct { context: *const m.AttemptContext, proxy: m.Actor, run_id: m.RunIdHex };

/// Resolve the judged producer, or the outcome that refuses it. Nothing below
/// is taken from the artifact: the actor, its observed image and its observed
/// process identity all come from the arming record.
fn bind(input: m.VerifyInput) union(enum) { ok: Bound, refused: m.VerifyOutcome } {
    const context = input.context orelse return .{ .refused = .{ .state = .unverifiable, .admission_gap = m.context_gap } };
    const proxy = actor(context.arming, input.subject_actor_id, "proxy") orelse return .{ .refused = .{ .state = .mismatched } };
    if (!sourceRole(input.artifact.ref, input.subject_actor_id)) return .{ .refused = .{ .state = .mismatched } };
    // What actually executed is the collector's hash of this actor's own live
    // process image, resolved against the cohort binaries observed at arming.
    const image = m.resolveExecutable(context.arming, proxy) orelse return .{ .refused = .{ .state = .unverifiable, .admission_gap = binary_binding_gap } };
    if (image.kind != .proxy) return .{ .refused = .{ .state = .mismatched } };
    const slots = image.experimental_zc_slots orelse return .{ .refused = .{ .state = .mismatched } };
    if (slots != context.manifest.row_spec.contender.slots()) return .{ .refused = .{ .state = .mismatched } };
    // The trace must be this attempt's proxy process, not another run's export
    // that happens to parse. The identity is the observed one in the arming
    // record, which `appendProxyIdentityChecks` has already reconciled against
    // the proxy's own `process.json`.
    const identity = proxy.identity orelse return .{ .refused = .{ .state = .mismatched } };
    if (identity.kind != .proxy_process_run_id or identity.origin != .observed) return .{ .refused = .{ .state = .mismatched } };
    const run_id = m.RunIdHex.parse(identity.value) catch return .{ .refused = .{ .state = .mismatched } };
    return .{ .ok = .{ .context = context, .proxy = proxy, .run_id = run_id } };
}

// ---------------------------------------------------------------------------
// replay
// ---------------------------------------------------------------------------

/// The declared zero-copy opcode for this row, or null when the row declares
/// none. `config.zerocopy` decides whether one is owed at all.
fn declaredOpcode(spec: m.RowSpec) ?ev.Opcode {
    return switch (spec.memlock.opcode) {
        .none => null,
        .send_zc => .send_zc,
        .sendmsg_zc => .sendmsg_zc,
    };
}

fn isZeroCopy(opcode: ev.Opcode) bool {
    return opcode == .send_zc or opcode == .sendmsg_zc;
}

fn replay(bound: Bound, artifact: m.ArtifactInput) Error!Replay {
    const spec = bound.context.manifest.row_spec;
    const declared = declaredOpcode(spec);
    const slots = spec.contender.slots();
    var reader = artifact.open() catch return error.Malformed;
    errdefer reader.close() catch {};
    var lines: m.artifact_reader.Lines = .{ .reader = &reader };
    var buffer: [line_limit]u8 = undefined;
    var scratch: [parse_scratch]u8 = undefined;

    const header_line = (lines.next(&buffer) catch return error.Malformed) orelse return error.Malformed;
    const header = try parseLine(Header, &scratch, header_line);
    if (!std.mem.eql(u8, header.kind, "header") or !std.mem.eql(u8, header.schema, schema) or header.version != schema_version) return error.Malformed;
    // A trace that does not name its own process cannot be bound to this
    // attempt's proxy; a trace that names another process is not this one's.
    const recorded_run = header.run_id orelse return .mismatched;
    if (!m.RunIdHex.fromBytes(&recorded_run).eql(bound.run_id)) return .mismatched;

    var table: [connection_table]Connection = @splat(.{});
    var seen = Observed{};
    var events: u64 = 0;
    var worker: ?u32 = null;
    var last_ns: ?u64 = null;
    var pending_snapshot: ?SnapshotRow = null;
    var snapshot_seen: [snapshot_slots]bool = @splat(false);
    var saw_ready = false;
    var saw_stopped = false;
    var setup_attempts: u8 = 0;
    var summary: ?ev.Summary = null;
    var unbounded = false;

    while (true) {
        const line = (lines.next(&buffer) catch return error.Malformed) orelse break;
        if (summary != null) return error.Malformed; // nothing follows the terminal summary
        const envelope = try parseLine(Envelope, &scratch, line);
        if (pending_snapshot != null and !std.mem.eql(u8, envelope.kind, "event")) return error.Malformed;
        if (std.mem.eql(u8, envelope.kind, "snapshot")) {
            if (saw_stopped) return error.Malformed;
            const row = try parseLine(SnapshotRow, &scratch, line);
            // The producer's own topology: three slots, the exit snapshot in
            // the last, each published at most once.
            if (row.snapshot.id >= snapshot_slots or snapshot_seen[row.snapshot.id]) return error.Malformed;
            if (row.snapshot.purpose == .exit and row.snapshot.id != snapshot_slots - 1) return error.Malformed;
            if (row.snapshot.purpose == .setup and (saw_ready or row.snapshot.id != setup_attempts)) return error.Malformed;
            snapshot_seen[row.snapshot.id] = true;
            pending_snapshot = row;
            continue;
        }
        if (std.mem.eql(u8, envelope.kind, "summary")) {
            summary = (try parseLine(SummaryRow, &scratch, line)).summary;
            continue;
        }
        if (!std.mem.eql(u8, envelope.kind, "event")) return error.Malformed;
        const record = (try parseLine(EventRow, &scratch, line)).record;
        const event = record.event;

        // The producer numbers its own records from one and never reorders
        // them; a gap or repeat is a defective export, not a late record.
        if (record.sequence != events + 1) return error.Malformed;
        if (worker) |id| {
            if (record.worker != id) return error.Malformed;
        } else worker = record.worker;
        const ns = record.monotonic_ns orelse return error.Malformed;
        if (last_ns) |last| {
            if (ns < last) return error.Malformed;
        }
        last_ns = ns;
        if (saw_stopped) return error.Malformed;
        if (event.snapshot_id) |id| {
            const snapshot = pending_snapshot orelse return error.Malformed;
            if (snapshot.snapshot.id != id or snapshot.snapshot.worker != record.worker) return error.Malformed;
            // A setup snapshot belongs to a setup attempt and an exit snapshot
            // to a terminal event; the two are never interchangeable.
            const purpose: SnapshotPurpose = switch (event.kind) {
                .ring_setup_attempt => .setup,
                .worker_stopped, .worker_init_failed => .exit,
                else => return error.Malformed,
            };
            if (snapshot.snapshot.purpose != purpose) return error.Malformed;
        } else if (pending_snapshot != null) return error.Malformed;
        pending_snapshot = null;
        switch (event.kind) {
            .worker_ready => {
                if (saw_ready) return error.Malformed;
                saw_ready = true;
            },
            .ring_setup_attempt => {
                if (saw_ready or setup_attempts == setup_attempt_limit or event.snapshot_id == null) return error.Malformed;
                setup_attempts += 1;
            },
            .worker_stopped => {
                if (!saw_ready) return error.Malformed;
                saw_stopped = true;
            },
            .worker_init_failed => {
                if (saw_ready) return error.Malformed;
                seen.init_failed = true;
                saw_stopped = true;
            },
            else => if (!saw_ready) return error.Malformed,
        }
        events += 1;

        // ---- A1: the opcode this send actually carried -------------------
        if (event.kind == .send_selected) {
            const opcode = event.opcode orelse return error.Malformed;
            const zero_copy = isZeroCopy(opcode);
            // A zero-copy submission is exactly a submission that took a
            // notification slot. A record claiming one without the other
            // contradicts the producer's own selection path.
            if (zero_copy != (event.slot != null)) return error.Malformed;
            if (event.slot) |slot| if (slot >= slots) return error.Malformed;
            seen.sends += 1;
            if (zero_copy) {
                seen.zc_sends += 1;
                if (!spec.config.zerocopy) {
                    // The row's required configuration was not in effect.
                    seen.config_violations += 1;
                } else if (declared == null or opcode != declared.?) {
                    // The row was measured as a different opcode cell than the
                    // one its specification declares.
                    seen.opcode_violations += 1;
                }
            }
        }

        // ---- §3: a cancellation completion must name its exact target -----
        if (event.kind == .cancel_completed) {
            const correlated = event.target_user_data != null and event.cause_sequence != null;
            if (correlated and event.cause_sequence.? >= record.sequence) return error.Malformed;
            if (!correlated) seen.uncorrelated_cancels += 1;
        }

        // ---- A4: the connection reference history ------------------------
        if (event.connection) |index| {
            const generation = event.generation orelse return error.Malformed;
            if (index >= connection_table) {
                unbounded = true;
            } else {
                const slot = &table[index];
                var first = false;
                if (!slot.bound or slot.generation != generation) {
                    // The pool reuses an index under a fresh generation.
                    slot.* = .{ .generation = generation, .bound = true };
                    first = true;
                } else if (slot.freed) {
                    // A generation the producer already freed cannot record
                    // another event; that is a use after free, not a reuse.
                    return error.Malformed;
                }
                if (event.refs) |refs| {
                    if (first) {
                        // The first event of a generation has no predecessor
                        // to differ from: it seeds the tally, it is not
                        // checked against one.
                        slot.refs = refs;
                    } else {
                        // Acquire and release carry the post-mutation count;
                        // every other event restates the current tally.
                        const expected: u16 = switch (event.kind) {
                            .reference_acquired => std.math.add(u16, slot.refs, 1) catch return error.Malformed,
                            .reference_released => if (slot.refs == 0) return error.Malformed else slot.refs - 1,
                            else => slot.refs,
                        };
                        if (refs != expected) return error.Malformed;
                        slot.refs = refs;
                    }
                } else if (event.kind == .reference_acquired or event.kind == .reference_released or event.kind == .connection_free) {
                    // The producer always states the count on the events that
                    // change or close the lifetime; a silent one is defective.
                    return error.Malformed;
                }
                if (event.kind == .reference_acquired or event.kind == .reference_released) seen.transitions += 1;
                if (event.kind == .connection_free) {
                    // A connection released while it still owes references is
                    // the producer contradicting its own lifetime rule.
                    if (slot.refs != 0) return error.Malformed;
                    slot.freed = true;
                }
            }
        } else if (event.generation != null) return error.Malformed;
    }

    if (pending_snapshot != null) return error.Malformed;
    const terminal = summary orelse return error.Malformed;
    if (!saw_ready and !seen.init_failed) return error.Malformed;
    if (!saw_stopped) return error.Malformed;
    if (worker) |id| {
        if (terminal.worker != id) return error.Malformed;
    } else if (events != 0) return error.Malformed;
    if (!terminal.enabled) return error.Malformed;
    if (terminal.recorded != events) return error.Malformed;
    if (terminal.attempted != events + terminal.dropped) return error.Malformed;
    if (terminal.capacity < terminal.recorded) return error.Malformed;
    // The producer's own completeness flag must equal what its own counters
    // say; a record that disagrees with itself is defective evidence.
    const loss_free = terminal.enabled and terminal.dropped == 0 and
        terminal.clock_regressions == 0 and terminal.clock_failures == 0 and terminal.uncorrelated_cancels == 0;
    if (terminal.loss_free != loss_free) return error.Malformed;
    // Replay already refuses a regressed or missing clock line by line, so a
    // retained summary claiming either contradicts the retained history.
    if (terminal.clock_regressions != 0 or terminal.clock_failures != 0) return error.Malformed;
    seen.dropped = terminal.dropped;
    // The producer tallies an uncorrelated cancel as it records one, including
    // for a record its bounded storage then dropped, so the replayed count is
    // a lower bound on the retained tally and must equal it when nothing was
    // dropped. A summary claiming fewer than the retained history shows is a
    // record that disagrees with itself.
    if (seen.uncorrelated_cancels > terminal.uncorrelated_cancels) return error.Malformed;
    if (terminal.dropped == 0 and seen.uncorrelated_cancels != terminal.uncorrelated_cancels) return error.Malformed;
    if ((lines.next(&buffer) catch return error.Malformed) != null) return error.Malformed;
    reader.close() catch return error.Malformed;
    if (unbounded) return .unbounded;
    return .{ .observed = seen };
}

const Run = union(enum) { refused: m.VerifyOutcome, observed: Observed };

fn run(input: m.VerifyInput) Run {
    const bound = switch (bind(input)) {
        .refused => |outcome| return .{ .refused = outcome },
        .ok => |value| value,
    };
    const result = replay(bound, input.artifact) catch |err| switch (err) {
        error.Malformed => return .{ .refused = .{ .state = .malformed } },
    };
    return switch (result) {
        .mismatched => .{ .refused = .{ .state = .mismatched } },
        .unbounded => .{ .refused = .{ .state = .unverifiable, .admission_gap = table_gap } },
        .observed => |seen| .{ .observed = seen },
    };
}

/// A1. A zero-copy row must have submitted exactly the opcode it declared; a
/// copy-path row must have submitted no zero-copy opcode at all. A complete
/// negative — every send observed, the wrong opcode used — stays `present`
/// with its count. A trace with no send, or a zero-copy row whose trace holds
/// no zero-copy submission, never armed the case: each says so in its own
/// words rather than passing vacuously or borrowing the other's gap.
pub fn verifyOpcodeIdentity(input: m.VerifyInput) m.VerifyOutcome {
    // Provenance is resolved first: a trace that is not this attempt's proxy
    // is refused as such, before anything is said about the row's opcode.
    const seen = switch (run(input)) {
        .refused => |outcome| return outcome,
        .observed => |value| value,
    };
    const spec = input.context.?.manifest.row_spec;
    if (spec.config.zerocopy and declaredOpcode(spec) == null) return .{ .state = .unverifiable, .admission_gap = undeclared_opcode_gap };
    if (seen.sends == 0) return .{ .state = .unverifiable, .admission_gap = no_send_gap };
    if (spec.config.zerocopy and seen.zc_sends == 0) return .{ .state = .unverifiable, .admission_gap = no_zero_copy_send_gap };
    return .{
        .state = .present,
        .opcode_violations = seen.opcode_violations,
        .config_violations = seen.config_violations,
        .dropped = seen.dropped,
        .uncorrelated_cancels = seen.uncorrelated_cancels,
        .generator_failures = @intFromBool(seen.init_failed),
    };
}

/// A4. Every reference transition reconciles with the producer's own running
/// count, a connection is freed only at zero references, and no event follows
/// a generation's free. A trace holding no transition at all has no history to
/// admit and says so rather than passing vacuously.
pub fn verifyTransitionRefcount(input: m.VerifyInput) m.VerifyOutcome {
    const seen = switch (run(input)) {
        .refused => |outcome| return outcome,
        .observed => |value| value,
    };
    if (seen.transitions == 0) return .{ .state = .unverifiable, .admission_gap = no_connection_gap };
    return .{
        .state = .present,
        .dropped = seen.dropped,
        .uncorrelated_cancels = seen.uncorrelated_cancels,
        .generator_failures = @intFromBool(seen.init_failed),
    };
}

test {
    _ = @import("validation_trace_test.zig");
}
