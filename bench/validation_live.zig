//! A6: hard-stop lifecycle history (§4, §8 teardown).
//!
//! The collector's descriptor names four raw artifacts inside the judged
//! attempt's collected inventory: the retained `zl4-final-prefix` witness and
//! the three files of the collector-owned durable archive the proxy published
//! into (`archive.json`, `checkpoints.bin`, `data.bin`). Admission replays the
//! archive's own hash-chained segments frame by frame, up to and including the
//! exact checkpoint the witness names, and reconstructs the proxy's slot,
//! notification and cancellation history from the producer's own records.
//!
//! Why the archive and not the proxy's exit export: a process that is hard
//! stopped writes no exit export. The history that survives a hard stop is the
//! one the collector already holds, which is what §4 item 5 asks to be
//! recorded ("interrupted connections and their last observed state"). The
//! archive is read here at exactly the extent the witness fixes, which the
//! producer-scope receipt inside that witness places after the collector
//! observed the scope empty -- so the replayed prefix spans the row's stop,
//! whatever ended the producer.
//!
//! What this does NOT establish, first: any kernel release. The witness's
//! `kernel_reference_release` is always `not-derived` and is read here only as
//! the literal it must be; it is never a release. Neither is process exit,
//! scope emptiness, archive existence nor a missing summary frame. An
//! obligation the history leaves open at its end is admitted as exactly that
//! -- an obligation whose release was never observed -- and is never reported
//! as freed. ADR-0006 records that a connection with parked zero-copy chains
//! legitimately waits for the kernel, so an open obligation at the end of a
//! hard-stopped history is an expected condition and raises no gate here.
//!
//! What this does NOT establish, second: an independent observation of the
//! proxy. Every replayed field is the proxy's own record of what it submitted
//! and what it observed. What the archive adds over the proxy's own exit
//! export is *survival*: the bytes were copied out, hash-chained and fixed by
//! an external owner, and the checkpoint chain below is re-derived here rather
//! than taken from the collector's own summary of it. What is caught is a
//! producer that contradicts itself and an archive whose chain, segment hashes
//! or frame continuity do not reconstruct.
//!
//! The same limit applies to the record reconciliation below. The witness's
//! `record_sequence` is the collector's own online reading of the highest
//! `sequence` the producer wrote into a record of this same archive
//! (`stream_archive.Interpretation`), not a second counter the producer
//! transmitted separately. A hard-stopped worker publishes no terminal summary
//! frame, so no such counter exists. The reconciliation therefore catches a
//! retained prefix shorter than the publication; it cannot catch a producer
//! whose own numbering was uniformly wrong.
//!
//! Retained duplication, deliberate: `apply` below restates part of the
//! notification-obligation grammar that `bench/collect/bounded_replay.py`'s
//! `LifecycleReplay` applies to the same records on the collector side -- and
//! restates less of it, since that owner also tracks buffer ownership, cancel
//! incarnations and pool generations. The collector's replay is a consumer's
//! state, computed before this artifact was frozen and not published in it; a
//! verifier that read its conclusions would be reading a self-reported
//! aggregate. So the rules are reimplemented here under a bound. This is a
//! drift risk and is recorded as one in `bench/EVIDENCE.md`.
//!
//! What this does NOT establish, third: §4's hard-stop *timing* milestones
//! (SIGTERM at the declared hold point, hard stop at +15 s, replacement within
//! +30 s). Those are the recovery supervisor's own observations against a
//! clock; this artifact carries neither the signal times nor the replacement
//! milestones, and `gate.hardstop_15s` / `gate.replacement_30s` are therefore
//! not this verifier's to raise.
//!
//! What this does NOT establish, fourth: completeness of the *row*. Two
//! separate completeness questions are answered, and neither is that one.
//! Whether the producer lost anything before publication is its own sticky
//! flags, which it sets the moment its recorder stops being loss-free and
//! which the retained witness must carry as zero. Whether the archive holds
//! the whole publication is the reconciliation between the records this replay
//! read and the producer's own last published record sequence. Neither says
//! the ring was large enough for the offered load; `bench/EVIDENCE.md` records
//! that whole-row history is unobtainable at the contract's offered load with
//! the planned ring, and a refusal here is what that condition produces.
//!
//! Borrowed storage, measured rather than estimated and asserted in
//! `bench/validation_live_test.zig`: one 16,448-byte frame window, one
//! 6,144-byte obligation table, one 16,384-byte connection table, one
//! 4,096-byte checkpoint slot and one 8,192-byte read chunk.
const std = @import("std");
const m = @import("validation_manifest.zig");
const wires = @import("evidence");
const transport = wires.transport;
const codec = wires.codec;

/// The collector's descriptor. Bounded, so the parser's arena is bounded.
pub const descriptor_limit = 16384;
/// The retained `zl4-final-prefix` witness. Its largest field is the 128-hex
/// source header read; the rest are integers and two bounded texts.
pub const witness_limit = 16384;
/// `archive.json` is written into one 4096-byte checkpoint slot's worth of
/// canonical JSON by `bench/collect/evidence_archive.py::Archive.create`.
pub const archive_manifest_limit = 4096;
/// One checkpoint slot: 4-byte little-endian length, canonical JSON, zero pad.
pub const slot_bytes = 4096;
/// The streaming window over `data.bin`. Segments are bounded by the archive's
/// own `max_batch_bytes` (at most 16 MiB) and are never materialized.
pub const read_chunk = 8192;
/// Concurrently open notification obligations the bounded replay covers. A
/// history that exceeds this is reported with a stated gap, never judged over
/// a silently truncated prefix of its own obligations. The producer's own
/// bound is `pool_capacity * 2 * slots`, which its metadata declares and which
/// is millions of entries; the contract's rows declare ten slow readers and
/// sixteen victims.
pub const obligation_table = 256;
/// Connection indices the bounded free/generation table covers, matching
/// `bench/validation_trace.zig`'s bound over the same producer's indices.
pub const connection_table = 4096;

pub const schema = "zl4-live-history";
pub const witness_schema = "zl4-final-prefix";
pub const archive_version: u32 = 3;
pub const stream_wire_version: u32 = 2;
pub const stream_magic = "ZL4STRM2";

pub const binary_binding_gap: m.AdmissionGap = .{ .text = "no retained actor-to-observed-binary binding for the judged hard-stop producer (arming.actors.executable absent, unresolved or contradicted)", .class = .unestablished };
pub const obligation_bound_gap: m.AdmissionGap = .{ .text = "the retained history holds more concurrent notification obligations than the bounded replay covers", .class = .analyzer_limit };
pub const connection_bound_gap: m.AdmissionGap = .{ .text = "the retained history uses a connection index outside the bounded admission table", .class = .analyzer_limit };
pub const history_incomplete_gap: m.AdmissionGap = .{ .text = "the retained archive holds fewer operation records than the producer's own last published record sequence, so the hard-stop history is short of the publication", .class = .retained_incomplete };
pub const producer_loss_gap: m.AdmissionGap = .{ .text = "the producer's own sticky flags record a publication or recorder failure, so the retained history is not whole", .class = .retained_incomplete };
pub const no_history_gap: m.AdmissionGap = .{ .text = "the retained archive holds no proxy operation record, so no lifecycle history is observable", .class = .unestablished };
pub const scope_text_gap: m.AdmissionGap = .{ .text = "the producer-scope receipt carries text outside the printable-ASCII encoding this verifier reproduces", .class = .analyzer_limit };

/// The collector's A6 descriptor over the archive it owns and the witness it
/// retained. It asserts nothing about the history; the replay reads the bytes.
pub const Bundle = struct {
    schema: []const u8,
    schema_version: u32,
    attempt: m.AttemptId,
    /// `stream-archives/<name>.final.json`, the retained final-prefix witness.
    final_prefix: m.ArtifactRef,
    /// The archive's three files, exactly as `evidence_archive` version 3
    /// names them.
    archive_manifest: m.ArtifactRef,
    archive_checkpoints: m.ArtifactRef,
    archive_data: m.ArtifactRef,
};

const Error = error{Malformed};
/// The witness grammar can also refuse an encoding it cannot reproduce, and
/// report the producer's own declared loss as itself.
const WitnessError = error{ Malformed, ScopeText, ProducerLoss };
/// The replay can also reach one of its two stated bounds.
const ReplayError = error{ Malformed, UnboundedObligations, UnboundedConnections };

// ---------------------------------------------------------------------------
// retained witness and archive grammar
// ---------------------------------------------------------------------------

const StreamId = struct { run_id: m.RunIdHex, worker: u32 };

const Receipt = struct {
    archive_id: m.RunIdHex,
    stream: StreamId,
    checkpoint: u64,
    checkpoint_hash: m.Sha256Hex,
    sequence: u64,
    logical_end: u64,
};

/// The producer-scope quiescence receipt, with its fields in the *sorted* order
/// `bench/collect/evidence_archive.py::_json` serializes them in, so the
/// canonical re-encoding below reproduces the exact bytes the retained
/// `scope_receipt_sha256` was taken over.
const ScopeReceipt = struct {
    admission_closed: bool,
    cgroup: []const u8,
    collector_pid: u64,
    deadline_ns: u64,
    device: u64,
    inode: u64,
    kill_attempted: bool,
    kill_failed: bool,
    kill_requested: bool,
    observed_empty_ns: u64,
    start_ns: u64,
    version: u32,
};

const Source = struct {
    device: u64,
    inode: u64,
    size: u64,
    end_read_hex: []const u8,
    header_read_hex: []const u8,
    read_begin_ns: u64,
    read_end_ns: u64,
};

/// The producer's own stream header frame, as the witness retained it and as
/// the archive's first frame must repeat it.
const Metadata = struct {
    kind: []const u8,
    schema: []const u8,
    version: u32,
    run_id: [16]u8,
    worker: u32,
    pid: u32,
    tid: u32,
    evidence_events: u32,
    record_staging_capacity: u32,
    pool_capacity: u32,
    buffer_capacity: u32,
    slots: u32,
    cancel_capacity: u32,
    clock: []const u8,

    fn eql(a: Metadata, b: Metadata) bool {
        return std.mem.eql(u8, a.kind, b.kind) and std.mem.eql(u8, a.schema, b.schema) and
            a.version == b.version and std.mem.eql(u8, &a.run_id, &b.run_id) and
            a.worker == b.worker and a.pid == b.pid and a.tid == b.tid and
            a.evidence_events == b.evidence_events and a.record_staging_capacity == b.record_staging_capacity and
            a.pool_capacity == b.pool_capacity and a.buffer_capacity == b.buffer_capacity and
            a.slots == b.slots and a.cancel_capacity == b.cancel_capacity and
            std.mem.eql(u8, a.clock, b.clock);
    }
};

const Witness = struct {
    schema: []const u8,
    version: u32,
    name: []const u8,
    checkpoint: Receipt,
    archive_directory: []const u8,
    metadata: Metadata,
    source: Source,
    source_flags: u64,
    scope_receipt: ScopeReceipt,
    scope_receipt_sha256: m.Sha256Hex,
    summary_observed: bool,
    record_sequence: u64,
    kernel_reference_release: []const u8,
};

const ArchiveManifest = struct {
    version: u32,
    archive_id: m.RunIdHex,
    stream: StreamId,
    max_batch_bytes: u64,
};

/// Fields in the sorted order `evidence_archive.py::_json` serializes them in,
/// so the canonical re-encoding in `replay` reproduces the retained slot.
const Checkpoint = struct {
    archive_id: m.RunIdHex,
    bytes: u64,
    first_sequence: u64,
    logical_end: u64,
    logical_start: u64,
    number: u64,
    previous: m.Sha256Hex,
    segment_hash: m.Sha256Hex,
    sequence: u64,
    stream: StreamId,
    version: u32,
};

fn parseJson(comptime T: type, arena: std.mem.Allocator, bytes: []const u8) Error!T {
    return std.json.parseFromSliceLeaky(T, arena, bytes, .{}) catch error.Malformed;
}

fn hexByte(text: []const u8, at: usize) Error!u8 {
    return std.fmt.parseInt(u8, text[at .. at + 2], 16) catch error.Malformed;
}

/// Little-endian u64 at `at` inside a lowercase-hex text of raw bytes.
fn hexWord(text: []const u8, at: usize) Error!u64 {
    var value: u64 = 0;
    var i: usize = 0;
    while (i < 8) : (i += 1) value |= @as(u64, try hexByte(text, at + 2 * (7 - i))) << @intCast(8 * (7 - i));
    return value;
}

/// The producer-scope receipt re-encoded exactly as its retained hash was
/// taken, or the refusal that says the encoding cannot be reproduced here.
/// `bench/collect/acquisition_evidence.py::_json` is that encoder: sorted
/// keys, no separators and -- unlike `evidence_archive.py`'s same-named
/// helper, which the checkpoint slots below use -- no trailing newline.
fn scopeDigest(scope: ScopeReceipt, buffer: []u8) WitnessError!m.Sha256Hex {
    for (scope.cgroup) |byte| if (byte < 0x20 or byte > 0x7e) return error.ScopeText;
    return m.sha256Hex(m.canonicalJson(scope, buffer) catch return error.Malformed);
}

/// The full `zl4-final-prefix` grammar, restated over the retained bytes.
/// `bench/collect/acquisition_evidence.py::validate_final_prefix_format` is the
/// producer-side statement of the same rules; the differences are enumerated:
/// that function also re-reads the retained file and compares it to a witness
/// the caller supplies (there is only one copy here, so there is nothing to
/// compare), and it returns a typed receipt for further Python consumers.
/// Every field check below is the same check, including that function's own
/// `_text` bound on each of the three retained texts and its 32-bit bound on
/// the collector's pid.
fn checkWitness(witness: Witness, scratch: []u8) WitnessError!void {
    if (!std.mem.eql(u8, witness.schema, witness_schema) or witness.version != 1 or
        !std.mem.eql(u8, witness.kernel_reference_release, "not-derived")) return error.Malformed;
    // The producer's own sticky flags. A set flag is a stated publication or
    // recorder failure, which is an expected capacity outcome rather than a
    // defective record, so it is reported as its own refusal.
    if (witness.source_flags != 0) return error.ProducerLoss;
    const scope = witness.scope_receipt;
    // `_text`: non-empty, at most 4096 bytes, no NUL. The scope's cgroup is
    // one of these texts on the producer's side and is bounded with them.
    for ([_][]const u8{ witness.name, witness.archive_directory, scope.cgroup }) |text| {
        if (text.len == 0 or text.len > 4096 or std.mem.indexOfScalar(u8, text, 0) != null) return error.Malformed;
    }
    if (scope.version != 1 or scope.collector_pid == 0 or scope.collector_pid > std.math.maxInt(u32) or !scope.admission_closed or
        scope.kill_attempted != (scope.kill_requested or scope.kill_failed) or
        !(scope.start_ns <= scope.observed_empty_ns and scope.observed_empty_ns < scope.deadline_ns)) return error.Malformed;
    const digest = try scopeDigest(scope, scratch);
    if (!digest.eql(witness.scope_receipt_sha256)) return error.Malformed;

    const receipt = witness.checkpoint;
    if (receipt.checkpoint == 0 or receipt.sequence == 0 or receipt.logical_end == 0 or
        receipt.checkpoint > receipt.sequence) return error.Malformed;

    const source = witness.source;
    if (source.end_read_hex.len != 16 or source.header_read_hex.len != 128 or
        !isLowerHex(source.end_read_hex) or !isLowerHex(source.header_read_hex)) return error.Malformed;
    var magic: [8]u8 = undefined;
    for (&magic, 0..) |*byte, i| byte.* = try hexByte(source.header_read_hex, 2 * i);
    const version = try hexWord(source.header_read_hex, 16);
    const ring_bytes = try hexWord(source.header_read_hex, 32);
    const end = try hexWord(source.header_read_hex, 48);
    const flags = try hexWord(source.header_read_hex, 64);
    const sequence = try hexWord(source.header_read_hex, 80);
    const intent = try hexWord(source.header_read_hex, 96);
    const state = try hexWord(source.header_read_hex, 112);
    const end_read = try hexWord(source.end_read_hex, 0);
    if (!std.mem.eql(u8, &magic, stream_magic) or version != stream_wire_version or
        ring_bytes < 65536 or ring_bytes > 256 << 20 or ring_bytes % 8 != 0 or
        source.size != ring_bytes + 64 or (state != 0 and state != 1) or flags != 0 or
        end % 8 != 0 or sequence != intent or sequence != receipt.sequence or
        end != receipt.logical_end or end_read != end or
        !(scope.observed_empty_ns <= source.read_begin_ns and
            source.read_begin_ns <= source.read_end_ns and
            source.read_end_ns < scope.deadline_ns)) return error.Malformed;

    const metadata = witness.metadata;
    if (!std.mem.eql(u8, metadata.kind, "header") or
        !std.mem.eql(u8, metadata.schema, "zl4-stream-evidence") or
        metadata.version != stream_wire_version or !std.mem.eql(u8, metadata.clock, "MONOTONIC") or
        !m.RunIdHex.fromBytes(&metadata.run_id).eql(receipt.stream.run_id) or
        metadata.worker != receipt.stream.worker or metadata.pid == 0 or metadata.tid == 0 or
        metadata.evidence_events == 0 or metadata.record_staging_capacity != 1 or
        witness.record_sequence >= receipt.sequence) return error.Malformed;
}

fn isLowerHex(text: []const u8) bool {
    for (text) |c| if (!((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'))) return false;
    return true;
}

// ---------------------------------------------------------------------------
// bounded lifecycle replay
// ---------------------------------------------------------------------------

/// One notification obligation the producer's own records opened and have not
/// yet resolved. Only open obligations are retained: a resolved one carries no
/// further rule, and retaining them would grow with the history.
pub const Obligation = struct {
    connection: u32,
    generation: u16,
    direction: u1,
    slot: u8,
    user_data: u64,
    state: enum { selected, owed, completion_observed },
};

pub const Connection = struct { generation: u16 = 0, bound: bool = false, freed: bool = false };

const Observed = struct {
    /// Operation records replayed out of the archive.
    records: u64 = 0,
    /// Zero-copy submissions, each of which took a notification slot.
    zc_sends: u64 = 0,
    /// Notification releases the producer actually recorded.
    releases: u64 = 0,
    /// Obligations still open where the retained history ends. Expected under
    /// a hard stop (ADR-0006) and admitted as history, never as a release and
    /// never as a gate.
    unreleased: u64 = 0,
    /// Cancellation completions carrying no target `user_data` (§3).
    uncorrelated_cancels: u64 = 0,
};

/// The three archive files, already resolved inside the collected inventory.
const Sources = struct {
    manifest: m.ArtifactInput,
    checkpoints: m.ArtifactInput,
    data: m.ArtifactInput,
};

const Lifecycle = struct {
    open: [obligation_table]Obligation = undefined,
    used: usize = 0,
    table: [connection_table]Connection = @splat(.{}),
    seen: Observed = .{},
    slots: u32,

    fn find(self: *Lifecycle, connection: u32, direction: u1, slot: u8) ?*Obligation {
        for (self.open[0..self.used]) |*o| {
            if (o.connection == connection and o.direction == direction and o.slot == slot) return o;
        }
        return null;
    }

    fn findData(self: *Lifecycle, connection: u32, direction: u1, user_data: u64) ?*Obligation {
        for (self.open[0..self.used]) |*o| {
            if (o.connection == connection and o.direction == direction and o.user_data == user_data) return o;
        }
        return null;
    }

    fn close(self: *Lifecycle, entry: *Obligation) void {
        const index = (@intFromPtr(entry) - @intFromPtr(&self.open[0])) / @sizeOf(Obligation);
        self.used -= 1;
        self.open[index] = self.open[self.used];
    }
};

/// Every rule below is stated over the producer's own fields. A missing field
/// on an event that must carry it is a defective record, not a silent zero.
fn apply(state: *Lifecycle, record: codec.Record) ReplayError!void {
    const event = record.event;
    // The producer numbers its own records from one and never reorders them.
    // A gap is not a late record: the recorder does not consume a sequence
    // number for a record it dropped, so a gap here is a retained history
    // missing something that was published.
    state.seen.records += 1;
    if (record.sequence != state.seen.records) return error.Malformed;
    const connection = event.connection orelse {
        if (event.generation != null) return error.Malformed;
        if (event.kind == .cancel_completed and event.target_user_data == null) state.seen.uncorrelated_cancels += 1;
        return;
    };
    const generation = event.generation orelse return error.Malformed;
    if (connection >= connection_table) return error.UnboundedConnections;
    const slot_entry = &state.table[connection];
    if (!slot_entry.bound or slot_entry.generation != generation) {
        // The pool reuses an index under a fresh generation. Any obligation
        // still open under the old generation was never resolved and cannot
        // be attributed to the new one; that is the producer contradicting
        // its own free rule, which `connection_free` below enforces.
        for (state.open[0..state.used]) |o| if (o.connection == connection) return error.Malformed;
        slot_entry.* = .{ .generation = generation, .bound = true };
    } else if (slot_entry.freed) return error.Malformed;

    if (event.kind == .cancel_completed and event.target_user_data == null) state.seen.uncorrelated_cancels += 1;

    if (event.kind == .connection_free) {
        for (state.open[0..state.used]) |o| if (o.connection == connection) return error.Malformed;
        slot_entry.freed = true;
        return;
    }

    const direction = event.direction orelse switch (event.kind) {
        // These four are per-direction by construction; one without a
        // direction is a defective record, not an event about the whole
        // connection.
        .send_selected, .send_completed, .notification_completed, .notification_released => return error.Malformed,
        else => return,
    };
    switch (event.kind) {
        .send_selected => {
            const opcode = event.opcode orelse return error.Malformed;
            const zero_copy = opcode == .send_zc or opcode == .sendmsg_zc;
            const slot = event.slot;
            if (zero_copy != (slot != null)) return error.Malformed;
            if (!zero_copy) return;
            if (slot.? >= state.slots) return error.Malformed;
            // §3: no slot may be reused while its notification is owed.
            if (state.find(connection, direction, slot.?) != null) return error.Malformed;
            if (state.used == obligation_table) return error.UnboundedObligations;
            state.open[state.used] = .{
                .connection = connection,
                .generation = generation,
                .direction = direction,
                .slot = slot.?,
                .user_data = event.user_data orelse return error.Malformed,
                .state = .selected,
            };
            state.used += 1;
            state.seen.zc_sends += 1;
        },
        .send_completed => {
            const user_data = event.user_data orelse return error.Malformed;
            const entry = state.findData(connection, direction, user_data) orelse {
                // A copying send owns no slot and owes no notification. A
                // record that names a slot without an open obligation is a
                // completion the producer never selected.
                if (event.slot != null) return error.Malformed;
                return;
            };
            const flags = event.cqe_flags orelse return error.Malformed;
            if (event.result == null or entry.state != .selected or flags & 8 != 0) return error.Malformed;
            // F_MORE establishes the owed completion before any mask mutation.
            if (flags & 2 != 0) entry.state = .owed else state.close(entry);
        },
        .notification_completed, .notification_released => {
            const user_data = event.user_data orelse return error.Malformed;
            const entry = state.findData(connection, direction, user_data) orelse return error.Malformed;
            const flags = event.cqe_flags orelse return error.Malformed;
            if (event.result == null or flags & 8 == 0) return error.Malformed;
            if (event.kind == .notification_completed) {
                if (entry.state != .owed) return error.Malformed;
                entry.state = .completion_observed;
            } else {
                if (entry.state != .completion_observed) return error.Malformed;
                const bit = @as(u8, 1) << @intCast(entry.slot);
                inline for (.{ event.zc_pending, event.zc_failed, event.zc_pin }) |mask| {
                    if ((mask orelse return error.Malformed) & bit != 0) return error.Malformed;
                }
                state.close(entry);
                state.seen.releases += 1;
            }
        },
        else => {},
    }
}

// ---------------------------------------------------------------------------
// archive replay
// ---------------------------------------------------------------------------

fn readExact(reader: *m.artifact_reader.Reader, buffer: []u8) Error!void {
    var used: usize = 0;
    while (used < buffer.len) {
        const n = reader.read(buffer[used..]) catch return error.Malformed;
        if (n == 0) return error.Malformed;
        used += n;
    }
}

const Batch = struct {
    /// The frame assembly window: one complete frame at its largest.
    buffer: [transport.max_frame]u8 = undefined,
    used: usize = 0,
};

/// Replay the archive to exactly the witness's checkpoint. Nothing read here
/// is published before its segment hash and the whole checkpoint chain have
/// been re-derived: any failure returns `malformed` for the artifact, so the
/// interpretation below can never outlive a segment that did not verify.
fn replay(
    arena: std.mem.Allocator,
    sources: Sources,
    witness: Witness,
) ReplayError!Observed {
    var manifest_reader = sources.manifest.open() catch return error.Malformed;
    var manifest_buffer: [archive_manifest_limit]u8 = undefined;
    const manifest_bytes = m.artifact_reader.bounded(&manifest_reader, &manifest_buffer) catch return error.Malformed;
    manifest_reader.close() catch return error.Malformed;
    const archive = try parseJson(ArchiveManifest, arena, manifest_bytes);
    if (archive.version != archive_version or
        !archive.archive_id.eql(witness.checkpoint.archive_id) or
        !archive.stream.run_id.eql(witness.checkpoint.stream.run_id) or
        archive.stream.worker != witness.checkpoint.stream.worker or
        archive.max_batch_bytes < transport.header_size + 8 or archive.max_batch_bytes > 16 << 20) return error.Malformed;

    var checkpoints = sources.checkpoints.open() catch return error.Malformed;
    errdefer checkpoints.close() catch {};
    var data = sources.data.open() catch return error.Malformed;
    errdefer data.close() catch {};

    var state: Lifecycle = .{ .slots = witness.metadata.slots };
    var sequence: u64 = 0;
    var logical_end: u64 = 0;
    var previous = m.Sha256Hex{ .bytes = @splat('0') };
    var metadata_seen = false;
    var number: u64 = 1;
    while (number <= witness.checkpoint.checkpoint) : (number += 1) {
        var slot: [slot_bytes]u8 = undefined;
        try readExact(&checkpoints, &slot);
        const length = std.mem.readInt(u32, slot[0..4], .little);
        if (length == 0 or length > slot_bytes - 4) return error.Malformed;
        for (slot[4 + length ..]) |byte| if (byte != 0) return error.Malformed;
        const raw = slot[4 .. 4 + length];
        const digest = m.sha256Hex(raw);
        const checkpoint = try parseJson(Checkpoint, arena, raw);
        // `evidence_archive.py::_checkpoint` requires each slot to be the
        // canonical encoding of its own content -- sorted keys, no separators,
        // one trailing newline. `Checkpoint`'s fields are declared in that
        // sorted order so the re-encoding below reproduces it. The chain hash
        // is over the bytes on disk either way; this is the container's own
        // rule that those bytes are the only encoding of that content.
        var canonical: [slot_bytes]u8 = undefined;
        const encoded = m.canonicalJson(checkpoint, &canonical) catch return error.Malformed;
        if (raw.len != encoded.len + 1 or raw[encoded.len] != '\n' or
            !std.mem.eql(u8, raw[0..encoded.len], encoded)) return error.Malformed;
        if (checkpoint.version != archive_version or
            !checkpoint.archive_id.eql(archive.archive_id) or
            !checkpoint.stream.run_id.eql(archive.stream.run_id) or
            checkpoint.stream.worker != archive.stream.worker or
            checkpoint.number != number or checkpoint.first_sequence != sequence + 1 or
            checkpoint.logical_start != logical_end or !checkpoint.previous.eql(previous) or
            checkpoint.bytes == 0 or checkpoint.bytes > archive.max_batch_bytes) return error.Malformed;
        if (number == witness.checkpoint.checkpoint and
            (checkpoint.sequence != witness.checkpoint.sequence or
                checkpoint.logical_end != witness.checkpoint.logical_end or
                !digest.eql(witness.checkpoint.checkpoint_hash))) return error.Malformed;

        // ---- one bounded segment, hashed as it streams ------------------
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        var batch: Batch = .{};
        var remaining = checkpoint.bytes;
        var chunk: [read_chunk]u8 = undefined;
        while (remaining != 0) {
            const want: usize = @intCast(@min(remaining, chunk.len));
            try readExact(&data, chunk[0..want]);
            hasher.update(chunk[0..want]);
            remaining -= want;
            var cursor: usize = 0;
            while (cursor < want) {
                const take = @min(want - cursor, batch.buffer.len - batch.used);
                @memcpy(batch.buffer[batch.used..][0..take], chunk[cursor..][0..take]);
                batch.used += take;
                cursor += take;
                while (batch.used >= transport.header_size) {
                    const payload_length = std.mem.readInt(u64, batch.buffer[16..24], .little);
                    const kind_code = std.mem.readInt(u64, batch.buffer[24..32], .little);
                    if (kind_code < 1 or kind_code > 5) return error.Malformed;
                    const extent = transport.frameSize(@as(transport.Kind, @enumFromInt(kind_code)), payload_length) catch return error.Malformed;
                    if (batch.used < extent) break;
                    const frame = transport.decodeFrame(batch.buffer[0..extent]) catch return error.Malformed;
                    if (frame.descriptor.sequence != sequence + 1 or frame.descriptor.logical_start != logical_end) return error.Malformed;
                    sequence = frame.descriptor.sequence;
                    logical_end = frame.descriptor.logical_end;
                    switch (frame.kind) {
                        .metadata => {
                            // The archive's first frame is the producer's own
                            // stream header and must be the one the witness
                            // retained, field for field.
                            if (metadata_seen or sequence != 1) return error.Malformed;
                            const header = try parseJson(Metadata, arena, frame.payload);
                            if (!header.eql(witness.metadata)) return error.Malformed;
                            metadata_seen = true;
                        },
                        .record => {
                            if (!metadata_seen) return error.Malformed;
                            const record = codec.decode(frame.payload) catch return error.Malformed;
                            if (record.worker != witness.metadata.worker) return error.Malformed;
                            // A bound the replay cannot cover stops it here:
                            // continuing would reconstruct the remaining
                            // history from state the bound already truncated.
                            try apply(&state, record);
                        },
                        // Snapshots, health and the terminal summary are
                        // other keys' subjects and carry no rule here; their
                        // framing is still checked above.
                        .snapshot, .health, .summary => if (!metadata_seen) return error.Malformed,
                    }
                    std.mem.copyForwards(u8, batch.buffer[0 .. batch.used - extent], batch.buffer[extent..batch.used]);
                    batch.used -= extent;
                }
            }
        }
        if (batch.used != 0) return error.Malformed;
        if (!m.Sha256Hex.fromBytes(&hasher.finalResult()).eql(checkpoint.segment_hash)) return error.Malformed;
        if (checkpoint.sequence != sequence or checkpoint.logical_end != logical_end) return error.Malformed;
        previous = digest;
    }
    checkpoints.close() catch return error.Malformed;
    data.close() catch return error.Malformed;
    if (!metadata_seen) return error.Malformed;
    state.seen.unreleased = state.used;
    return state.seen;
}

// ---------------------------------------------------------------------------
// admission
// ---------------------------------------------------------------------------

fn actor(arming: m.Arming, id: []const u8, role: []const u8) ?m.Actor {
    var found: ?m.Actor = null;
    for (arming.actors) |a| if (std.mem.eql(u8, a.actor_id, id)) {
        if (found != null or !std.mem.eql(u8, a.role, role)) return null;
        found = a;
    };
    return found;
}

/// Every source this descriptor names is the collector's own archive of the
/// proxy's publication: the collector produced it and the proxy is its subject.
/// `archive.json` states the archive's identity and carries no observation, so
/// its clock domain is `none`; the witness and the two retained wires are
/// monotonic. Requiring one domain for all four would make the collector
/// declare a clock the manifest does not have.
fn sourceRole(ref: m.ArtifactRef, subject: []const u8, producer: []const u8, domain: m.ClockDomain) bool {
    return ref.role == .evidence and ref.clock_domain == domain and
        ref.evidence_keys.len == 0 and ref.subject_actor_ids.len == 1 and
        std.mem.eql(u8, ref.subject_actor_ids[0], subject) and
        std.mem.eql(u8, ref.producer_actor_id, producer);
}

/// The row families whose specification declares a hard stop at all. A6 is
/// required on exactly these rows (`bench/collect/runner.py::validate`).
fn declaresHardStop(spec: m.RowSpec) bool {
    return switch (spec.shape.workload) {
        .silent_peer, .rollback => true,
        else => false,
    };
}

pub fn verify(input: m.VerifyInput) m.VerifyOutcome {
    const context = input.context orelse return .{ .state = .unverifiable, .admission_gap = m.context_gap };
    var reader = input.artifact.open() catch return .{ .state = .malformed };
    defer reader.close() catch {};
    var buffer: [descriptor_limit]u8 = undefined;
    const bytes = m.artifact_reader.bounded(&reader, &buffer) catch return .{ .state = .malformed };
    reader.close() catch return .{ .state = .malformed };
    // The bounded descriptor and the bounded witness bound every allocation
    // below. Neither the archive's data nor its checkpoints are materialized:
    // the replay streams both.
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const bundle = m.parseStrictLeaky(Bundle, arena.allocator(), bytes, schema) catch return .{ .state = .malformed };
    if (!bundle.attempt.eql(context.manifest.attempt)) return .{ .state = .mismatched };

    const proxy = actor(context.arming, input.subject_actor_id, "proxy") orelse return .{ .state = .mismatched };
    // The descriptor is the collector's; a producer under test does not write
    // the file that pairs its own evidence.
    const collector = actor(context.arming, input.artifact.ref.producer_actor_id, "collector") orelse return .{ .state = .mismatched };
    const refs = [_]m.ArtifactRef{ bundle.final_prefix, bundle.archive_manifest, bundle.archive_checkpoints, bundle.archive_data };
    const domains = [_]m.ClockDomain{ .monotonic, .none, .monotonic, .monotonic };
    for (refs, domains, 0..) |ref, domain, i| {
        if (!sourceRole(ref, proxy.actor_id, collector.actor_id, domain)) return .{ .state = .mismatched };
        if (std.mem.eql(u8, ref.path, input.artifact.ref.path)) return .{ .state = .mismatched };
        for (refs[0..i]) |prior| if (std.mem.eql(u8, prior.path, ref.path)) return .{ .state = .mismatched };
    }
    if (!declaresHardStop(context.manifest.row_spec)) return .{ .state = .mismatched };

    // What actually executed is the collector's hash of the proxy's own live
    // process image, resolved against the cohort binaries observed at arming.
    const image = m.resolveExecutable(context.arming, proxy) orelse return .{ .state = .unverifiable, .admission_gap = binary_binding_gap };
    if (image.kind != .proxy) return .{ .state = .mismatched };
    const slots = image.experimental_zc_slots orelse return .{ .state = .mismatched };
    if (slots != context.manifest.row_spec.contender.slots()) return .{ .state = .mismatched };

    const witness_input = context.resolve(bundle.final_prefix) catch return .{ .state = .mismatched };
    var witness_reader = witness_input.open() catch return .{ .state = .malformed };
    var witness_buffer: [witness_limit]u8 = undefined;
    const witness_bytes = m.artifact_reader.bounded(&witness_reader, &witness_buffer) catch return .{ .state = .malformed };
    witness_reader.close() catch return .{ .state = .malformed };
    const witness = parseJson(Witness, arena.allocator(), witness_bytes) catch return .{ .state = .malformed };
    var scratch: [witness_limit]u8 = undefined;
    checkWitness(witness, &scratch) catch |err| switch (err) {
        error.ScopeText => return .{ .state = .unverifiable, .admission_gap = scope_text_gap },
        error.ProducerLoss => return .{ .state = .unverifiable, .admission_gap = producer_loss_gap },
        error.Malformed => return .{ .state = .malformed },
    };

    // The retained history must be this attempt's proxy process: the observed
    // run identity in the arming record, and the compiled slot layout of the
    // image that actually ran.
    const identity = proxy.identity orelse return .{ .state = .mismatched };
    if (identity.kind != .proxy_process_run_id or identity.origin != .observed) return .{ .state = .mismatched };
    const run_id = m.RunIdHex.parse(identity.value) catch return .{ .state = .mismatched };
    if (!m.RunIdHex.fromBytes(&witness.metadata.run_id).eql(run_id)) return .{ .state = .mismatched };
    if (witness.metadata.slots != slots) return .{ .state = .mismatched };
    if (witness.metadata.evidence_events != context.run.cohort.toolchain.evidence_events) return .{ .state = .mismatched };
    if (witness.metadata.pid != proxy.pid) return .{ .state = .mismatched };
    var owns_tid = false;
    for (proxy.tids) |tid| owns_tid = owns_tid or tid == witness.metadata.tid;
    if (!owns_tid) return .{ .state = .mismatched };

    const sources: Sources = .{
        .manifest = context.resolve(bundle.archive_manifest) catch return .{ .state = .mismatched },
        .checkpoints = context.resolve(bundle.archive_checkpoints) catch return .{ .state = .mismatched },
        .data = context.resolve(bundle.archive_data) catch return .{ .state = .mismatched },
    };
    const seen = replay(arena.allocator(), sources, witness) catch |err| switch (err) {
        error.UnboundedObligations => return .{ .state = .unverifiable, .admission_gap = obligation_bound_gap },
        error.UnboundedConnections => return .{ .state = .unverifiable, .admission_gap = connection_bound_gap },
        error.Malformed => return .{ .state = .malformed },
    };
    // Two different completeness questions, kept apart.
    //
    // Whether the *producer* lost anything is its own sticky flags: the
    // publication path sets flag 2 the moment its recorder's summary stops
    // being loss-free -- a dropped record, a clock regression or fault, an
    // uncorrelated cancel -- and then stops publishing
    // (`src/evidence_linux.zig::publishStaging`). `checkWitness` requires
    // those flags to be zero, which is the producer's own statement that
    // nothing was lost before the bytes reached the archive; it is checked
    // here from the retained witness rather than taken from the collector.
    //
    // Whether the *archive* holds all of it is this reconciliation: the
    // replay above requires dense record numbering from one, so the records
    // it read must reach the producer's own last published record sequence.
    // Fewer is a retained prefix short of the publication; more is the
    // archive and the witness contradicting each other.
    if (seen.records > witness.record_sequence) return .{ .state = .malformed };
    if (seen.records < witness.record_sequence) return .{ .state = .unverifiable, .admission_gap = history_incomplete_gap };
    if (seen.records == 0) return .{ .state = .unverifiable, .admission_gap = no_history_gap };
    return .{ .state = .present, .uncorrelated_cancels = seen.uncorrelated_cancels };
}

test {
    _ = @import("validation_live_test.zig");
}
