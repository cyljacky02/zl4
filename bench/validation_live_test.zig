const std = @import("std");
const m = @import("validation_manifest.zig");
const f = m.fixtures;
const a6 = @import("validation_live.zig");
const wires = @import("evidence");
const transport = wires.transport;
const codec = wires.codec;

const t = std.testing;

fn json(a: std.mem.Allocator, value: anytype) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    try m.writeJson(value, &w.writer);
    return w.written();
}

// ---------------------------------------------------------------------------
// the producer's own bytes
// ---------------------------------------------------------------------------

const worker: u32 = 0;
const slots: u32 = 4;
/// `f.proxy_run_id` as the 16 raw bytes the producer's header carries.
const run_bytes = [16]u8{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };

/// The producer's stream header, as both the witness and the archive's first
/// frame must carry it.
const Metadata = struct {
    kind: []const u8 = "header",
    schema: []const u8 = "zl4-stream-evidence",
    version: u32 = 2,
    run_id: [16]u8 = run_bytes,
    worker: u32 = worker,
    pid: u32 = 100,
    tid: u32 = 101,
    evidence_events: u32 = 65536,
    record_staging_capacity: u32 = 1,
    pool_capacity: u32 = 1024,
    buffer_capacity: u32 = 8192,
    slots: u32 = slots,
    cancel_capacity: u32 = 256,
    clock: []const u8 = "MONOTONIC",
};

const Ev = codec.Record;
const Event = wires.evidence.Event;

fn record(sequence: u64, event: Event) Ev {
    return .{ .worker = worker, .sequence = sequence, .monotonic_ns = 1000 + sequence, .event = event };
}

/// One connection's complete zero-copy notification lifetime, plus its free.
fn cleanRecords(arena: std.mem.Allocator) ![]Ev {
    return arena.dupe(Ev, &.{
        record(1, .{ .kind = .send_selected, .connection = 1, .generation = 1, .direction = 0, .slot = 0, .opcode = .send_zc, .user_data = 77 }),
        record(2, .{ .kind = .send_completed, .connection = 1, .generation = 1, .direction = 0, .user_data = 77, .cqe_flags = 2, .result = 100 }),
        record(3, .{ .kind = .notification_completed, .connection = 1, .generation = 1, .direction = 0, .user_data = 77, .cqe_flags = 8, .result = 0 }),
        record(4, .{ .kind = .notification_released, .connection = 1, .generation = 1, .direction = 0, .user_data = 77, .cqe_flags = 8, .result = 0, .zc_pending = 0, .zc_failed = 0, .zc_pin = 0 }),
        record(5, .{ .kind = .connection_free, .connection = 1, .generation = 1 }),
    });
}

const Frame = struct { kind: transport.Kind, payload: []const u8 };

/// The three archive files, built exactly as `evidence_archive` version 3
/// writes them, so the replay under test reads real bytes rather than a
/// reimplementation of its own expectations.
const Archive = struct {
    manifest_json: []const u8,
    checkpoints: []const u8,
    data: []const u8,
    sequence: u64,
    logical_end: u64,
    last_hash: m.Sha256Hex,
    slots: u64,

    const archive_id = m.RunIdHex{ .bytes = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1".* };

    /// `segments` gives the number of frames in each segment, in order.
    fn build(arena: std.mem.Allocator, frames: []const Frame, segments: []const usize) !Archive {
        // Both documents carry their keys in the sorted order
        // `evidence_archive.py::_json` writes, and each checkpoint slot gets
        // that encoder's trailing newline.
        const manifest_json = try json(arena, .{
            .archive_id = archive_id,
            .max_batch_bytes = @as(u64, 16 << 20),
            .stream = .{ .run_id = m.RunIdHex.fromBytes(&run_bytes), .worker = worker },
            .version = @as(u32, 3),
        });
        var data: std.ArrayList(u8) = .empty;
        var checkpoints: std.ArrayList(u8) = .empty;
        var sequence: u64 = 0;
        var logical_end: u64 = 0;
        var previous = m.Sha256Hex{ .bytes = @splat('0') };
        var next: usize = 0;
        for (segments, 0..) |count, i| {
            const segment_start = data.items.len;
            const first_sequence = sequence + 1;
            const logical_start = logical_end;
            for (frames[next .. next + count]) |frame| {
                var buffer: [transport.max_frame]u8 = undefined;
                const encoded = try transport.encodeFrame(frame.kind, sequence + 1, logical_end, frame.payload, &buffer);
                try data.appendSlice(arena, encoded);
                sequence += 1;
                logical_end += encoded.len;
            }
            next += count;
            const segment = data.items[segment_start..];
            const checkpoint_json = try json(arena, .{
                .archive_id = archive_id,
                .bytes = @as(u64, segment.len),
                .first_sequence = first_sequence,
                .logical_end = logical_end,
                .logical_start = logical_start,
                .number = @as(u64, i + 1),
                .previous = previous,
                .segment_hash = m.sha256Hex(segment),
                .sequence = sequence,
                .stream = .{ .run_id = m.RunIdHex.fromBytes(&run_bytes), .worker = worker },
                .version = @as(u32, 3),
            });
            // `json` already ends the document with the newline
            // `evidence_archive.py::_json` writes; the slot is those bytes.
            const raw = checkpoint_json;
            previous = m.sha256Hex(raw);
            try appendSlot(arena, &checkpoints, raw);
        }
        return .{
            .manifest_json = manifest_json,
            .checkpoints = checkpoints.items,
            .data = data.items,
            .sequence = sequence,
            .logical_end = logical_end,
            .last_hash = previous,
            .slots = segments.len,
        };
    }

    fn appendSlot(arena: std.mem.Allocator, out: *std.ArrayList(u8), raw: []const u8) !void {
        var length: [4]u8 = undefined;
        std.mem.writeInt(u32, &length, @intCast(raw.len), .little);
        try out.appendSlice(arena, &length);
        try out.appendSlice(arena, raw);
        try out.appendNTimes(arena, 0, a6.slot_bytes - 4 - raw.len);
    }
};

// ---------------------------------------------------------------------------
// the retained final-prefix witness
// ---------------------------------------------------------------------------

const Scope = struct {
    admission_closed: bool = true,
    cgroup: []const u8 = "/sys/fs/cgroup/zl4/attempt-1/producers",
    collector_pid: u64 = 4242,
    deadline_ns: u64 = 60_000_000_000,
    device: u64 = 66306,
    inode: u64 = 12345,
    kill_attempted: bool = true,
    kill_failed: bool = false,
    kill_requested: bool = true,
    observed_empty_ns: u64 = 5000,
    start_ns: u64 = 1000,
    version: u32 = 1,
};

/// `bench/collect/acquisition_evidence.py::_json` over the `Scope` defaults,
/// produced by that module itself and pinned here -- with no trailing newline,
/// which is where it differs from `evidence_archive.py`'s same-named helper.
/// The canonical encoding the verifier reproduces is checked against these
/// exact bytes, so a divergence from the producer's encoder fails rather than
/// agreeing with itself.
const python_scope_json = "{\"admission_closed\":true,\"cgroup\":\"/sys/fs/cgroup/zl4/attempt-1/producers\",\"collector_pid\":4242,\"deadline_ns\":60000000000,\"device\":66306,\"inode\":12345,\"kill_attempted\":true,\"kill_failed\":false,\"kill_requested\":true,\"observed_empty_ns\":5000,\"start_ns\":1000,\"version\":1}";
const python_scope_sha256 = "b7c153f6589a59bf5014ae546cb75f98dee701967ccf3f9ffad3eda07b531530";

const ring_bytes: u64 = 1 << 20;

/// The 64-byte ZL4STRM2 source header the collector read, rendered as the hex
/// the witness carries.
fn headerHex(arena: std.mem.Allocator, sequence: u64, logical_end: u64, magic: []const u8, version: u64) ![]const u8 {
    var raw: [64]u8 = @splat(0);
    @memcpy(raw[0..8], magic);
    const words = [_]u64{ version, ring_bytes, logical_end, 0, sequence, sequence, 0 };
    for (words, 0..) |value, i| std.mem.writeInt(u64, raw[8 + 8 * i ..][0..8], value, .little);
    return std.fmt.allocPrint(arena, "{x}", .{&raw});
}

fn endHex(arena: std.mem.Allocator, logical_end: u64) ![]const u8 {
    var raw: [8]u8 = undefined;
    std.mem.writeInt(u64, &raw, logical_end, .little);
    return std.fmt.allocPrint(arena, "{x}", .{&raw});
}

// ---------------------------------------------------------------------------
// one complete attempt, mutated one field at a time
// ---------------------------------------------------------------------------

const Scenario = struct {
    arena: std.mem.Allocator,
    manifest: m.Manifest,
    run: m.Run,
    arming: m.Arming,
    artifacts: []m.ArtifactInput,
    bundle: a6.Bundle,
    witness: std.json.Value,
    archive: Archive,

    const witness_index = 1;
    const manifest_index = 2;
    const checkpoints_index = 3;
    const data_index = 4;
    const descriptor_index = 5;

    fn init(arena: std.mem.Allocator, slugs: []u8, workload: m.Workload) !Scenario {
        var spec = f.spec(.zc4, 0);
        spec.shape.workload = workload;
        spec.required_evidence = try arena.dupe(m.EvidenceRequirement, &.{.{ .key = .a6_hardstop_history, .subject_actor_id = "proxy", .producer_actor_id = "collector" }});
        const rows = try m.declareRows(arena, &.{spec}, slugs);
        var manifest = f.manifest(rows[0]);
        manifest.assigned_identities = &.{};
        const bins = try arena.dupe(m.ObservedBinary, &f.binaries(4));
        var arming = f.arming(manifest, bins);
        const actors = try arena.dupe(m.Actor, &.{ f.actors[0], f.actors[1] });
        actors[1].actor_id = "collector";
        actors[1].role = "collector";
        actors[1].identity = null;
        actors[1].executable = null;
        arming.actors = actors;
        var self: Scenario = .{
            .arena = arena,
            .manifest = manifest,
            .run = f.run(rows),
            .arming = arming,
            .artifacts = try arena.alloc(m.ArtifactInput, 6),
            .bundle = undefined,
            .witness = undefined,
            .archive = undefined,
        };
        const frames = try cleanFrames(arena, try cleanRecords(arena));
        try self.wire(frames, try split(arena, frames), 5);
        return self;
    }

    /// Rebuild the archive from `frames`, the witness over it and the
    /// descriptor over both.
    fn wire(self: *Scenario, frames: []const Frame, segments: []const usize, attempted: u64) !void {
        self.archive = try Archive.build(self.arena, frames, segments);
        try self.wireWitness(attempted);
    }

    /// Rebuild the witness over the current archive, and the descriptor over
    /// both. Separate from `wire` so a case may mutate the archive's bytes and
    /// still present a witness that agrees with them.
    fn wireWitness(self: *Scenario, attempted: u64) !void {
        const a = self.archive;
        self.witness = try std.json.parseFromSliceLeaky(std.json.Value, self.arena, try json(self.arena, .{
            .schema = "zl4-final-prefix",
            .version = @as(u32, 1),
            .name = "proxy",
            .checkpoint = .{
                .archive_id = Archive.archive_id,
                .stream = .{ .run_id = m.RunIdHex.fromBytes(&run_bytes), .worker = worker },
                .checkpoint = a.slots,
                .checkpoint_hash = a.last_hash,
                .sequence = a.sequence,
                .logical_end = a.logical_end,
            },
            .archive_directory = "stream-archives/proxy",
            .metadata = Metadata{},
            .source = .{
                .device = @as(u64, 66306),
                .inode = @as(u64, 999),
                .size = ring_bytes + 64,
                .end_read_hex = try endHex(self.arena, a.logical_end),
                .header_read_hex = try headerHex(self.arena, a.sequence, a.logical_end, "ZL4STRM2", 2),
                .read_begin_ns = @as(u64, 6000),
                .read_end_ns = @as(u64, 7000),
            },
            .source_flags = @as(u64, 0),
            .scope_receipt = Scope{},
            .scope_receipt_sha256 = try m.Sha256Hex.parse(python_scope_sha256),
            .summary_observed = false,
            .record_sequence = attempted,
            .kernel_reference_release = "not-derived",
        }), .{});
        try self.seal();
    }

    /// Re-hash every source and rebuild the descriptor over them.
    fn seal(self: *Scenario) !void {
        const a = self.archive;
        self.artifacts[0] = f.processArtifact(f.process_json);
        // The four raw names the collector's flattening produces, with the
        // clock domain `runner.artifact_metadata` assigns each of them.
        self.artifacts[witness_index] = source("raw/stream-archives__proxy.final.json", try json(self.arena, self.witness), .monotonic);
        self.artifacts[manifest_index] = source("raw/stream-archives__proxy__archive.json", a.manifest_json, .none);
        self.artifacts[checkpoints_index] = source("raw/stream-archives__proxy__checkpoints.bin", a.checkpoints, .monotonic);
        self.artifacts[data_index] = source("raw/stream-archives__proxy__data.bin", a.data, .monotonic);
        self.bundle = .{
            .schema = a6.schema,
            .schema_version = 1,
            .attempt = self.manifest.attempt,
            .final_prefix = self.artifacts[witness_index].ref,
            .archive_manifest = self.artifacts[manifest_index].ref,
            .archive_checkpoints = self.artifacts[checkpoints_index].ref,
            .archive_data = self.artifacts[data_index].ref,
        };
        try self.reseal();
    }

    /// Re-encode the descriptor alone, after a caller mutated it.
    fn reseal(self: *Scenario) !void {
        self.artifacts[descriptor_index] = f.artifactFrom("raw/live-history.json", "collector", &.{"proxy"}, try json(self.arena, self.bundle), &.{.a6_hardstop_history}, .monotonic);
        for (self.artifacts) |*artifact| artifact.boot_id = f.boot_id;
    }

    fn source(path: []const u8, content: []const u8, domain: m.ClockDomain) m.ArtifactInput {
        return f.artifactFrom(path, "collector", &.{"proxy"}, content, &.{}, domain);
    }

    /// Replace one field of the retained witness and re-hash it.
    fn setWitness(self: *Scenario, path: []const []const u8, value: std.json.Value) !void {
        var object = &self.witness.object;
        for (path[0 .. path.len - 1]) |key| object = &object.getPtr(key).?.object;
        try object.put(self.arena, path[path.len - 1], value);
        try self.seal();
    }

    fn context(self: *Scenario) !m.AttemptContext {
        const refs = try self.arena.alloc(m.ArtifactRef, self.artifacts.len);
        for (self.artifacts, refs) |artifact, *ref| ref.* = artifact.ref;
        const lifecycle = f.lifecycle(self.manifest.attempt, refs);
        return .{
            .run = self.run,
            .manifest = self.manifest,
            .arming = self.arming,
            .milestones = try self.arena.dupe(m.Milestone, &lifecycle),
            .collected = refs,
            .artifacts = self.artifacts,
        };
    }

    fn verify(self: *Scenario) !m.VerifyOutcome {
        const ctx = try self.arena.create(m.AttemptContext);
        ctx.* = try self.context();
        return a6.verify(.{
            .key = .a6_hardstop_history,
            .subject_actor_id = "proxy",
            .artifact = self.artifacts[descriptor_index],
            .assigned_identity = null,
            .context = ctx,
        });
    }
};

const silent_peer: m.Workload = .{ .silent_peer = .{ .victims = 16, .hardstop_s = 15, .replacement_s = 30, .victim_window_s = 15, .background = null } };

/// The producer's own publication order: its stream header, its operation
/// records, then a health frame. The health frame is not A6's subject, but it
/// is why the frame sequence is longer than the record count -- which is what
/// makes a retained history with holes expressible at all.
fn cleanFrames(arena: std.mem.Allocator, records: []const Ev) ![]Frame {
    var frames: std.ArrayList(Frame) = .empty;
    try frames.append(arena, .{ .kind = .metadata, .payload = try json(arena, Metadata{}) });
    for (records) |r| {
        var buffer: [codec.max_size]u8 = undefined;
        const encoded = try codec.encode(r, &buffer);
        try frames.append(arena, .{ .kind = .record, .payload = try arena.dupe(u8, encoded) });
    }
    try frames.append(arena, .{ .kind = .health, .payload = try json(arena, .{ .kind = "health", .version = @as(u32, 2), .worker = worker, .sequence = @as(u64, 1) }) });
    return frames.items;
}

/// Every fixture archive keeps more than one segment, so the checkpoint chain
/// is exercised by every case rather than only by the case that breaks it.
fn split(arena: std.mem.Allocator, frames: []const Frame) ![]const usize {
    if (frames.len < 2) return arena.dupe(usize, &.{frames.len});
    return arena.dupe(usize, &.{ 1, frames.len - 1 });
}

fn scenario(arena: std.mem.Allocator, slugs: []u8) !Scenario {
    return Scenario.init(arena, slugs, silent_peer);
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

test "canonical scope-receipt encoding reproduces the producer's own bytes" {
    var buffer: [4096]u8 = undefined;
    const encoded = try m.canonicalJson(Scope{}, &buffer);
    try t.expectEqualStrings(python_scope_json, encoded);
    try t.expectEqualStrings(python_scope_sha256, m.sha256Hex(encoded).slice());
}

test "the bounded replay states its own borrowed storage exactly" {
    // The figures in the module comment are these, measured rather than
    // estimated.
    try t.expectEqual(@as(usize, 16448), transport.max_frame);
    try t.expectEqual(@as(usize, 6144), a6.obligation_table * @sizeOf(a6.Obligation));
    try t.expectEqual(@as(usize, 16384), a6.connection_table * @sizeOf(a6.Connection));
    try t.expectEqual(@as(usize, 4096), a6.slot_bytes);
    try t.expectEqual(@as(usize, 8192), a6.read_chunk);
}

test "a complete hard-stop history is admitted from the archive the collector retained" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var slugs: [1024]u8 = undefined;
    var s = try scenario(arena.allocator(), &slugs);
    const outcome = try s.verify();
    try t.expectEqual(m.EvidenceState.present, outcome.state);
    try t.expectEqual(@as(u64, 0), outcome.uncorrelated_cancels);
}

test "an obligation still open where the history ends is admitted, not a gate" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [1024]u8 = undefined;
    var s = try scenario(a, &slugs);
    // The producer was stopped between the byte completion and the
    // notification: the release was never observed and is never inferred.
    const records = try a.dupe(Ev, (try cleanRecords(a))[0..2]);
    const frames = try cleanFrames(a, records);
    try s.wire(frames, try split(a, frames), 2);
    const outcome = try s.verify();
    try t.expectEqual(m.EvidenceState.present, outcome.state);
}

test "a cancellation completion naming no target is counted, not hidden" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [1024]u8 = undefined;
    var s = try scenario(a, &slugs);
    var records = try a.dupe(Ev, try cleanRecords(a));
    records[4] = record(5, .{ .kind = .cancel_completed, .connection = 1, .generation = 1, .direction = 0, .user_data = 78, .result = 0 });
    const frames = try cleanFrames(a, records);
    try s.wire(frames, try split(a, frames), 5);
    const outcome = try s.verify();
    try t.expectEqual(m.EvidenceState.present, outcome.state);
    try t.expectEqual(@as(u64, 1), outcome.uncorrelated_cancels);
}

// Each case mutates the clean scenario in exactly one place, so the rejection
// is attributable to that mutation. Every one of them reaches the rule it
// names: the positive above shares every other byte.
test "a producer that contradicts its own notification lifetime is refused" {
    const Case = struct { name: []const u8, records: []const Ev };
    const cases = [_]Case{
        .{ .name = "slot reused while its notification was owed", .records = &.{
            record(1, .{ .kind = .send_selected, .connection = 1, .generation = 1, .direction = 0, .slot = 0, .opcode = .send_zc, .user_data = 77 }),
            record(2, .{ .kind = .send_completed, .connection = 1, .generation = 1, .direction = 0, .user_data = 77, .cqe_flags = 2, .result = 100 }),
            record(3, .{ .kind = .send_selected, .connection = 1, .generation = 1, .direction = 0, .slot = 0, .opcode = .send_zc, .user_data = 78 }),
        } },
        .{ .name = "release without an observed completion", .records = &.{
            record(1, .{ .kind = .send_selected, .connection = 1, .generation = 1, .direction = 0, .slot = 0, .opcode = .send_zc, .user_data = 77 }),
            record(2, .{ .kind = .send_completed, .connection = 1, .generation = 1, .direction = 0, .user_data = 77, .cqe_flags = 2, .result = 100 }),
            record(3, .{ .kind = .notification_released, .connection = 1, .generation = 1, .direction = 0, .user_data = 77, .cqe_flags = 8, .result = 0, .zc_pending = 0, .zc_failed = 0, .zc_pin = 0 }),
        } },
        .{ .name = "release retaining its own slot mask", .records = &.{
            record(1, .{ .kind = .send_selected, .connection = 1, .generation = 1, .direction = 0, .slot = 0, .opcode = .send_zc, .user_data = 77 }),
            record(2, .{ .kind = .send_completed, .connection = 1, .generation = 1, .direction = 0, .user_data = 77, .cqe_flags = 2, .result = 100 }),
            record(3, .{ .kind = .notification_completed, .connection = 1, .generation = 1, .direction = 0, .user_data = 77, .cqe_flags = 8, .result = 0 }),
            record(4, .{ .kind = .notification_released, .connection = 1, .generation = 1, .direction = 0, .user_data = 77, .cqe_flags = 8, .result = 0, .zc_pending = 1, .zc_failed = 0, .zc_pin = 0 }),
        } },
        .{ .name = "connection freed with an unresolved obligation", .records = &.{
            record(1, .{ .kind = .send_selected, .connection = 1, .generation = 1, .direction = 0, .slot = 0, .opcode = .send_zc, .user_data = 77 }),
            record(2, .{ .kind = .send_completed, .connection = 1, .generation = 1, .direction = 0, .user_data = 77, .cqe_flags = 2, .result = 100 }),
            record(3, .{ .kind = .connection_free, .connection = 1, .generation = 1 }),
        } },
        .{ .name = "generation reused with an unresolved obligation", .records = &.{
            record(1, .{ .kind = .send_selected, .connection = 1, .generation = 1, .direction = 0, .slot = 0, .opcode = .send_zc, .user_data = 77 }),
            record(2, .{ .kind = .send_completed, .connection = 1, .generation = 1, .direction = 0, .user_data = 77, .cqe_flags = 2, .result = 100 }),
            record(3, .{ .kind = .send_selected, .connection = 1, .generation = 2, .direction = 0, .slot = 1, .opcode = .send_zc, .user_data = 79 }),
        } },
        .{ .name = "an event after the generation was freed", .records = &.{
            record(1, .{ .kind = .connection_free, .connection = 1, .generation = 1 }),
            record(2, .{ .kind = .send_selected, .connection = 1, .generation = 1, .direction = 0, .slot = 0, .opcode = .send_zc, .user_data = 77 }),
        } },
        .{ .name = "a notification completion no submission owed", .records = &.{
            record(1, .{ .kind = .notification_completed, .connection = 1, .generation = 1, .direction = 0, .user_data = 77, .cqe_flags = 8, .result = 0 }),
        } },
        .{ .name = "a zero-copy submission outside the compiled slot layout", .records = &.{
            record(1, .{ .kind = .send_selected, .connection = 1, .generation = 1, .direction = 0, .slot = 4, .opcode = .send_zc, .user_data = 77 }),
        } },
        .{ .name = "a record number the producer never published", .records = &.{
            record(1, .{ .kind = .send_selected, .connection = 1, .generation = 1, .direction = 0, .slot = 0, .opcode = .send_zc, .user_data = 77 }),
            record(3, .{ .kind = .send_completed, .connection = 1, .generation = 1, .direction = 0, .user_data = 77, .cqe_flags = 2, .result = 100 }),
        } },
        .{ .name = "a per-direction send with no direction", .records = &.{
            record(1, .{ .kind = .send_selected, .connection = 1, .generation = 1, .slot = 0, .opcode = .send_zc, .user_data = 77 }),
        } },
    };
    for (cases) |case| {
        var arena = std.heap.ArenaAllocator.init(t.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        var slugs: [1024]u8 = undefined;
        var s = try scenario(a, &slugs);
        const frames = try cleanFrames(a, case.records);
        try s.wire(frames, try split(a, frames), case.records.len);
        const outcome = try s.verify();
        t.expectEqual(m.EvidenceState.malformed, outcome.state) catch |err| {
            std.debug.print("case: {s}\n", .{case.name});
            return err;
        };
    }
}

test "a defective archive container is refused before any history is read" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [1024]u8 = undefined;
    // segment bytes, checkpoint chain, frame continuity and the receipt's own
    // extent are each re-derived here; each is broken on its own.
    const Mutation = enum { segment_byte, checkpoint_chain, frame_sequence, receipt_hash };
    for ([_]Mutation{ .segment_byte, .checkpoint_chain, .frame_sequence, .receipt_hash }) |mutation| {
        var s = try scenario(a, &slugs);
        switch (mutation) {
            .segment_byte => {
                const data = try a.dupe(u8, s.archive.data);
                data[transport.header_size] +%= 1;
                s.archive.data = data;
                try s.seal();
            },
            .checkpoint_chain => {
                const checkpoints = try a.dupe(u8, s.archive.checkpoints);
                // The second slot's `previous` no longer names the first.
                const at = std.mem.indexOfPos(u8, checkpoints, a6.slot_bytes, "\"previous\":\"").? + 12;
                checkpoints[at] = if (checkpoints[at] == 'a') 'b' else 'a';
                s.archive.checkpoints = checkpoints;
                try s.seal();
            },
            .frame_sequence => {
                const data = try a.dupe(u8, s.archive.data);
                // The second frame renumbers itself; its own checksum still
                // matches, so only continuity catches it.
                const first = try transport.frameSize(.metadata, std.mem.readInt(u64, data[16..24], .little));
                std.mem.writeInt(u64, data[first..][0..8], 9, .little);
                s.archive.data = data;
                try s.seal();
            },
            .receipt_hash => try s.setWitness(&.{ "checkpoint", "checkpoint_hash" }, .{ .string = "0" ** 64 }),
        }
        const outcome = try s.verify();
        t.expectEqual(m.EvidenceState.malformed, outcome.state) catch |err| {
            std.debug.print("mutation: {s}\n", .{@tagName(mutation)});
            return err;
        };
    }
}

test "a witness that fails its own grammar admits nothing" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [1024]u8 = undefined;
    const Case = struct { name: []const u8, path: []const []const u8, value: std.json.Value };
    const cases = [_]Case{
        .{ .name = "a derived kernel release", .path = &.{"kernel_reference_release"}, .value = .{ .string = "released" } },

        .{ .name = "a scope that was never closed to admission", .path = &.{ "scope_receipt", "admission_closed" }, .value = .{ .bool = false } },
        .{ .name = "a scope hash over other bytes", .path = &.{"scope_receipt_sha256"}, .value = .{ .string = "0" ** 64 } },
        .{ .name = "a read that began before the scope was observed empty", .path = &.{ "source", "read_begin_ns" }, .value = .{ .integer = 4000 } },
        .{ .name = "a foreign source wire", .path = &.{"source"}, .value = .null },
        .{ .name = "a staging capacity the producer never had", .path = &.{ "metadata", "record_staging_capacity" }, .value = .{ .integer = 2 } },
    };
    for (cases) |case| {
        var s = try scenario(a, &slugs);
        if (case.value == .null) {
            var object = try s.witness.object.get("source").?.object.clone(a);
            try object.put(a, "header_read_hex", .{ .string = try headerHex(a, s.archive.sequence, s.archive.logical_end, "ZL4STRM1", 2) });
            try s.setWitness(case.path, .{ .object = object });
        } else try s.setWitness(case.path, case.value);
        const outcome = try s.verify();
        t.expectEqual(m.EvidenceState.malformed, outcome.state) catch |err| {
            std.debug.print("case: {s}\n", .{case.name});
            return err;
        };
    }
}

test "a history that is not this attempt's proxy is refused as such" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [1024]u8 = undefined;
    {
        // Another process's run identity, carried consistently by the witness
        // and the archive's own header frame, so only the arming record's
        // observed identity rejects it.
        var s = try scenario(a, &slugs);
        var other = run_bytes;
        other[0] +%= 1;
        var metadata = Metadata{ .run_id = other };
        var frames = try cleanFrames(a, try cleanRecords(a));
        frames[0] = .{ .kind = .metadata, .payload = try json(a, metadata) };
        try s.wire(frames, try split(a, frames), 5);
        try s.setWitness(&.{ "metadata", "run_id" }, blk: {
            var array: std.json.Array = .init(a);
            for (other) |byte| try array.append(.{ .integer = byte });
            break :blk .{ .array = array };
        });
        try s.setWitness(&.{ "checkpoint", "stream", "run_id" }, .{ .string = m.RunIdHex.fromBytes(&other).slice() });
        metadata = Metadata{};
        try t.expectEqual(m.EvidenceState.mismatched, (try s.verify()).state);
    }
    {
        // The archive's own header frame disagrees with the witness that was
        // retained over it.
        var s = try scenario(a, &slugs);
        var frames = try cleanFrames(a, try cleanRecords(a));
        frames[0] = .{ .kind = .metadata, .payload = try json(a, Metadata{ .tid = 102 }) };
        try s.wire(frames, try split(a, frames), 5);
        try t.expectEqual(m.EvidenceState.malformed, (try s.verify()).state);
    }
    {
        // A row whose specification declares no hard stop has no hard-stop
        // history to admit, whatever the archive holds.
        var s = try Scenario.init(a, &slugs, .{ .rr = f.rr16k });
        try t.expectEqual(m.EvidenceState.mismatched, (try s.verify()).state);
    }
    {
        // The descriptor must name four distinct collected sources.
        var s = try scenario(a, &slugs);
        s.bundle.archive_data = s.bundle.archive_checkpoints;
        try s.reseal();
        try t.expectEqual(m.EvidenceState.mismatched, (try s.verify()).state);
    }
}

test "a checkpoint slot that is not its own canonical encoding is refused" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [1024]u8 = undefined;
    var s = try scenario(a, &slugs);
    // One segment, so the slot the encoding is mutated in is both the first
    // (its `previous` is the zero hash) and the receipt's. Its own hash is
    // then re-derived into the witness, so the chain check and the receipt
    // check both pass and only the canonical re-encoding rejects it: the
    // content is byte-identical, the encoding is not the container's.
    const frames = try cleanFrames(a, try cleanRecords(a));
    try s.wire(frames, &.{frames.len}, 5);
    try t.expectEqual(m.EvidenceState.present, (try s.verify()).state);
    const length = std.mem.readInt(u32, s.archive.checkpoints[0..4], .little);
    const spaced = try std.fmt.allocPrint(a, " {s}", .{s.archive.checkpoints[4 .. 4 + length]});
    const checkpoints = try a.alloc(u8, a6.slot_bytes);
    @memset(checkpoints, 0);
    std.mem.writeInt(u32, checkpoints[0..4], @intCast(spaced.len), .little);
    @memcpy(checkpoints[4..][0..spaced.len], spaced);
    s.archive.checkpoints = checkpoints;
    s.archive.last_hash = m.sha256Hex(spaced);
    try s.wireWitness(5);
    try t.expectEqual(m.EvidenceState.malformed, (try s.verify()).state);
}

test "the producer's own declared loss is reported as itself, not as corruption" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    var slugs: [1024]u8 = undefined;
    var s = try scenario(arena.allocator(), &slugs);
    // Sticky flag 2 is what the publication path sets the moment the
    // recorder's own summary stops being loss-free.
    try s.setWitness(&.{"source_flags"}, .{ .integer = 2 });
    const outcome = try s.verify();
    try t.expectEqual(m.EvidenceState.unverifiable, outcome.state);
    try t.expectEqualStrings(a6.producer_loss_gap, outcome.admission_gap.?);
}

test "a history with holes, and a history with nothing in it, each say so" {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slugs: [1024]u8 = undefined;
    {
        // The producer published six records and the archive retained five,
        // so the receipt's prefix is short of the publication. Six is still
        // below the frame sequence, so the witness's own grammar accepts it
        // and only the reconciliation rejects it.
        var s = try scenario(a, &slugs);
        try s.setWitness(&.{"record_sequence"}, .{ .integer = 6 });
        const outcome = try s.verify();
        try t.expectEqual(m.EvidenceState.unverifiable, outcome.state);
        try t.expectEqualStrings(a6.history_incomplete_gap, outcome.admission_gap.?);
    }
    {
        // The other direction is the witness and the archive contradicting
        // each other, which is a defective record rather than a short prefix.
        var s = try scenario(a, &slugs);
        try s.setWitness(&.{"record_sequence"}, .{ .integer = 4 });
        try t.expectEqual(m.EvidenceState.malformed, (try s.verify()).state);
    }
    {
        var s = try scenario(a, &slugs);
        const frames = try cleanFrames(a, &.{});
        try s.wire(frames, try split(a, frames), 0);
        const outcome = try s.verify();
        try t.expectEqual(m.EvidenceState.unverifiable, outcome.state);
        try t.expectEqualStrings(a6.no_history_gap, outcome.admission_gap.?);
    }
}

test "the registry offers A6 a typed verifier bound to the attempt context" {
    var found = false;
    for (m.production_verifiers) |v| if (v.key == .a6_hardstop_history) {
        found = true;
        try t.expectEqualStrings("a6.hardstop_history", v.name);
        try t.expect(v.requires_context);
        try t.expect(v.admits_present);
    };
    try t.expect(found);
}
