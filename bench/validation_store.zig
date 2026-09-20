//! Issue 77 validation foundation (Step 2B, A7): Linux durability for the
//! attempt store. Create-only directories, atomic write-once publication
//! (tmp + fsync + RENAME_NOREPLACE + directory fsync), append-only
//! milestones, raw artifacts that freeze at `collected`, and a reader that
//! ignores `.tmp` leftovers and treats a missing `result.json` as
//! unclassified. Schema, identity and classification logic live in
//! `validation_manifest.zig`; this file never interprets evidence.
//!
//! Layout under one run directory:
//!   run.json
//!   rows/<row_id>/attempt-<n>/manifest.json
//!   rows/<row_id>/attempt-<n>/arming.json
//!   rows/<row_id>/attempt-<n>/milestones.jsonl
//!   rows/<row_id>/attempt-<n>/raw/<producer file>
//!   rows/<row_id>/attempt-<n>/result.json | result.<k>.json
//!
//! No Windows durability is claimed; every operation reports
//! `error.UnsupportedPlatform` off Linux and the fixtures skip there.

const std = @import("std");
const builtin = @import("builtin");
const vm = @import("validation_manifest.zig");

const linux = std.os.linux;
const enabled = builtin.os.tag == .linux;

pub const fd_t = i32;
const MAX_FILE = 64 * 1024 * 1024;
// Linux UAPI flock operations (not exposed by Zig 0.16's linux namespace).
const LOCK_SH: i32 = 1;
const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;

fn check(rc: usize) !void {
    return switch (linux.errno(rc)) {
        .SUCCESS => {},
        .EXIST => error.AlreadyExists,
        .NOENT => error.NotFound,
        .NOTDIR => error.NotFound,
        .ACCES, .PERM => error.PermissionDenied,
        .NOSPC, .DQUOT => error.NoSpace,
        .IO => error.InputOutput,
        .LOOP => error.SymlinkNotAllowed,
        .AGAIN => error.WouldBlock,
        .BADF => error.BadFileDescriptor,
        .ISDIR => error.IsDirectory,
        else => error.Unexpected,
    };
}

fn fdOf(rc: usize) !fd_t {
    try check(rc);
    return @intCast(rc);
}

pub fn closeFd(fd: fd_t) void {
    if (comptime !enabled) return;
    _ = linux.close(fd);
}

fn zpath(buffer: *[256]u8, comptime fmt: []const u8, args: anytype) ![:0]const u8 {
    return std.fmt.bufPrintZ(buffer, fmt, args) catch error.NameTooLong;
}

/// Open (or create exclusively) a directory relative to `parent`.
pub fn openDir(parent: fd_t, name: [:0]const u8, mode: enum { must_create, may_exist, must_exist }) !fd_t {
    if (comptime !enabled) return error.UnsupportedPlatform;
    if (mode != .must_exist) {
        const rc = linux.mkdirat(parent, name.ptr, 0o700);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                // a new directory entry is durable only after its parent is synced
                try check(linux.fsync(parent));
            },
            .EXIST => if (mode == .must_create) return error.AlreadyExists,
            else => try check(rc),
        }
    }
    return fdOf(linux.openat(parent, name.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true, .NOFOLLOW = true }, 0));
}

fn writeAll(fd: fd_t, bytes: []const u8) !void {
    var done: usize = 0;
    while (done < bytes.len) {
        const rc = linux.write(fd, bytes[done..].ptr, bytes.len - done);
        try check(rc);
        if (rc == 0) return error.InputOutput;
        done += rc;
    }
}

fn exists(dir: fd_t, name: [:0]const u8) bool {
    const rc = linux.openat(dir, name.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return false;
    closeFd(@intCast(rc));
    return true;
}

var publish_nonce: std.atomic.Value(u64) = .init(0);

fn monotonicNs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

/// Write-once atomic publication. The temporary is uniquely named
/// (`<name>.<pid>.<monotonic ns>.tmp`) so a concurrent or crashed writer's
/// temporary is never touched; readers ignore every `*.tmp`. The final
/// rename never replaces an existing artifact.
fn atomicPublish(dir: fd_t, name: [:0]const u8, bytes: []const u8) !void {
    if (comptime !enabled) return error.UnsupportedPlatform;
    if (exists(dir, name)) return error.AlreadyExists;
    var tmp_buffer: [256]u8 = undefined;
    const nonce = publish_nonce.fetchAdd(1, .monotonic);
    const tmp = try zpath(&tmp_buffer, "{s}.{d}.{d}.{d}.tmp", .{ name, linux.getpid(), monotonicNs(), nonce });
    const fd = try fdOf(linux.openat(dir, tmp.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600));
    var published = false;
    defer if (!published) {
        _ = linux.unlinkat(dir, tmp.ptr, 0);
    };
    {
        defer closeFd(fd);
        try writeAll(fd, bytes);
        try check(linux.fsync(fd));
    }
    try check(linux.renameat2(dir, tmp.ptr, dir, name.ptr, .{ .NOREPLACE = true }));
    published = true;
    try check(linux.fsync(dir));
}

/// Serialize a typed artifact value exactly as the store publishes it.
pub fn serialize(allocator: std.mem.Allocator, value: anytype) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    vm.writeJson(value, &aw.writer) catch return error.OutOfMemory;
    return aw.toOwnedSlice();
}

/// Read a whole file; `null` when it does not exist.
pub fn readFile(allocator: std.mem.Allocator, dir: fd_t, name: [:0]const u8) !?[]u8 {
    if (comptime !enabled) return error.UnsupportedPlatform;
    const rc = linux.openat(dir, name.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) == .NOENT) return null;
    const fd = try fdOf(rc);
    defer closeFd(fd);
    var bytes_out: std.ArrayList(u8) = .empty;
    errdefer bytes_out.deinit(allocator);
    var chunk: [65536]u8 = undefined;
    while (true) {
        const n = linux.read(fd, &chunk, chunk.len);
        try check(n);
        if (n == 0) break;
        if (bytes_out.items.len + n > MAX_FILE) return error.FileTooLarge;
        try bytes_out.appendSlice(allocator, chunk[0..n]);
    }
    return try bytes_out.toOwnedSlice(allocator);
}

const DirEntry = struct { name: []const u8, kind: u8 };

/// Visit every entry of a directory (excluding `.` and `..`).
fn forEachEntry(dir: fd_t, context: anytype, comptime visit: anytype) !void {
    _ = linux.lseek(dir, 0, 0);
    var buffer: [16384]u8 align(8) = undefined;
    while (true) {
        const n = linux.getdents64(dir, &buffer, buffer.len);
        try check(n);
        if (n == 0) break;
        var offset: usize = 0;
        while (offset < n) {
            const entry: *align(1) const linux.dirent64 = @ptrCast(&buffer[offset]);
            const name_ptr: [*:0]const u8 = @ptrCast(&buffer[offset + @offsetOf(linux.dirent64, "name")]);
            const name = std.mem.span(name_ptr);
            offset += entry.reclen;
            if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            try visit(context, .{ .name = name, .kind = entry.type });
        }
    }
}

// ---------------------------------------------------------------------------
// run and attempt directories
// ---------------------------------------------------------------------------

/// Create `<root>/<run_id>/` exclusively and publish `run.json` from the
/// typed value. The store serializes; callers never supply bytes.
pub fn createRun(allocator: std.mem.Allocator, root: fd_t, run: vm.Run) !fd_t {
    if (comptime !enabled) return error.UnsupportedPlatform;
    try vm.verifyRun(run);
    const bytes = try serialize(allocator, run);
    defer allocator.free(bytes);
    var name: [256]u8 = undefined;
    const dir = try openDir(root, try zpath(&name, "{s}", .{run.run_id.slice()}), .must_create);
    errdefer closeFd(dir);
    try atomicPublish(dir, "run.json", bytes);
    const rows = try openDir(dir, "rows", .must_create);
    closeFd(rows);
    return dir;
}

pub fn attemptDirName(buffer: *[256]u8, attempt_no: u32) ![:0]const u8 {
    return zpath(buffer, "attempt-{d}", .{attempt_no});
}

fn openAttemptDir(run_dir: fd_t, row_id: vm.RowId, attempt_no: u32, mode: enum { must_create, must_exist }) !fd_t {
    const rows = try openDir(run_dir, "rows", .must_exist);
    defer closeFd(rows);
    var row_name: [256]u8 = undefined;
    const row = try openDir(rows, try zpath(&row_name, "{s}", .{row_id.slice()}), if (mode == .must_create) .may_exist else .must_exist);
    defer closeFd(row);
    var attempt_name: [256]u8 = undefined;
    return openDir(row, try attemptDirName(&attempt_name, attempt_no), if (mode == .must_create) .must_create else .must_exist);
}

pub fn openAttempt(run_dir: fd_t, row_id: vm.RowId, attempt_no: u32) !fd_t {
    if (comptime !enabled) return error.UnsupportedPlatform;
    return openAttemptDir(run_dir, row_id, attempt_no, .must_exist);
}

/// The stored attempt identity, read from `manifest.json` without trusting
/// anything else in it.
const ManifestIdentity = struct { schema: []const u8, schema_version: u32, attempt: vm.AttemptId };

fn storedAttempt(arena: std.mem.Allocator, attempt_dir: fd_t) !vm.AttemptId {
    const bytes = (try readFile(arena, attempt_dir, "manifest.json")) orelse return error.ManifestMissing;
    const id = std.json.parseFromSliceLeaky(ManifestIdentity, arena, bytes, .{ .ignore_unknown_fields = true }) catch return error.MalformedArtifact;
    if (!std.mem.eql(u8, id.schema, vm.SCHEMA_MANIFEST) or id.schema_version != vm.SCHEMA_VERSION) return error.WrongSchema;
    return id.attempt;
}

fn loadMilestones(arena: std.mem.Allocator, attempt_dir: fd_t) ![]vm.Milestone {
    const bytes = (try readFile(arena, attempt_dir, "milestones.jsonl")) orelse return &.{};
    return vm.parseMilestonesLeaky(arena, bytes);
}

// ---------------------------------------------------------------------------
// result chain
// ---------------------------------------------------------------------------

pub fn resultName(buffer: *[256]u8, k: u32) ![:0]const u8 {
    return if (k == 0) zpath(buffer, "result.json", .{}) else zpath(buffer, "result.{d}.json", .{k});
}

/// Parse `result.json` / `result.<k>.json`; other names are not results.
fn resultIndex(name: []const u8) ?u32 {
    if (std.mem.eql(u8, name, "result.json")) return 0;
    if (!std.mem.startsWith(u8, name, "result.") or !std.mem.endsWith(u8, name, ".json")) return null;
    const digits = name["result.".len .. name.len - ".json".len];
    if (digits.len == 0 or digits[0] == '0') return null;
    return std.fmt.parseInt(u32, digits, 10) catch null;
}

const Listing = struct {
    max_result: ?u32 = null,
    result_count: u32 = 0,
    pending_tmp: bool = false,
    malformed_result_name: bool = false,
    fn visit(self: *Listing, e: DirEntry) !void {
        if (std.mem.endsWith(u8, e.name, ".tmp")) self.pending_tmp = true;
        if (resultIndex(e.name)) |k| {
            self.result_count = std.math.add(u32, self.result_count, 1) catch return error.ResultChainUntrusted;
            self.max_result = if (self.max_result) |m| @max(m, k) else k;
        } else if (std.mem.startsWith(u8, e.name, "result.") and std.mem.endsWith(u8, e.name, ".json")) {
            self.malformed_result_name = true;
        }
    }
};

fn list(attempt_dir: fd_t) !Listing {
    var l: Listing = .{};
    try forEachEntry(attempt_dir, &l, Listing.visit);
    return l;
}

/// The hashes of the stored inputs a result must be bound to.
const StoredInputs = struct {
    run_sha256: vm.Sha256Hex,
    manifest_sha256: vm.Sha256Hex,
    arming_sha256: ?vm.Sha256Hex,
    milestones_sha256: vm.Sha256Hex,
    raw: []RawFile,
    collected_refs: []const vm.ArtifactRef,
    requirements: []const vm.EvidenceRequirement,
};

fn storedInputs(arena: std.mem.Allocator, attempt_dir: fd_t) !StoredInputs {
    // This helper is also called directly by publishResult, not only from
    // resolveResults, so it owns the shared lease for its raw re-derivation.
    const lease = try lockAttemptObserved(attempt_dir, false, null);
    defer closeFd(lease);
    if (exists(attempt_dir, ".raw-freeze.pending")) return error.PublicationIndeterminate;
    const run_dir = try fdOf(linux.openat(attempt_dir, "../../..", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0));
    defer closeFd(run_dir);
    const run_bytes = (try readFile(arena, run_dir, "run.json")) orelse return error.NotFound;
    const run = try vm.parseRunLeaky(arena, run_bytes);
    const manifest_bytes = (try readFile(arena, attempt_dir, "manifest.json")) orelse return error.ManifestMissing;
    const manifest = try vm.parseStrictLeaky(vm.Manifest, arena, manifest_bytes, vm.SCHEMA_MANIFEST);
    try vm.verifyManifest(manifest, run);
    const arming_bytes = try readFile(arena, attempt_dir, "arming.json");
    if (arming_bytes) |bytes| {
        const arming = try vm.parseArmingLeaky(arena, bytes);
        if (!arming.attempt.eql(manifest.attempt)) return error.ForeignAttempt;
    }
    const milestone_bytes = (try readFile(arena, attempt_dir, "milestones.jsonl")) orelse return error.NoMilestones;
    const milestones = try vm.parseMilestonesLeaky(arena, milestone_bytes);
    try vm.verifyMilestones(manifest.attempt, milestones);
    const terminal = vm.milestonesTerminal(milestones) orelse return error.AttemptNotTerminal;
    return .{
        .run_sha256 = vm.sha256Hex(run_bytes),
        .manifest_sha256 = vm.sha256Hex(manifest_bytes),
        .arming_sha256 = if (arming_bytes) |a| vm.sha256Hex(a) else null,
        .milestones_sha256 = vm.sha256Hex(milestone_bytes),
        // Partial output of an aborted attempt was never collected as
        // evidence and is deliberately outside the trusted result inputs.
        .raw = if (terminal == .collected) try hashRaw(arena, attempt_dir, false) else &.{},
        .collected_refs = if (terminal == .collected) milestones[milestones.len - 1].raw_artifacts.? else &.{},
        .requirements = if (terminal == .collected) manifest.row_spec.required_evidence else &.{},
    };
}

/// Does `result` describe exactly the stored files?
fn artifactRefEql(a: vm.ArtifactRef, b: vm.ArtifactRef) bool {
    if (!std.mem.eql(u8, a.path, b.path) or a.bytes != b.bytes or !a.sha256.eql(b.sha256)) return false;
    if (!std.mem.eql(u8, a.producer_actor_id, b.producer_actor_id) or a.clock_domain != b.clock_domain or a.role != b.role) return false;
    if (a.subject_actor_ids.len != b.subject_actor_ids.len) return false;
    for (a.subject_actor_ids, b.subject_actor_ids) |x, y| if (!std.mem.eql(u8, x, y)) return false;
    if (a.evidence_keys.len != b.evidence_keys.len) return false;
    for (a.evidence_keys, b.evidence_keys) |x, y| if (x != y) return false;
    return true;
}

fn boundToStored(result: vm.Result, attempt: vm.AttemptId, stored: StoredInputs) bool {
    if (!result.attempt.eql(attempt)) return false;
    if (!result.inputs.run_sha256.eql(stored.run_sha256)) return false;
    if (!result.inputs.manifest_sha256.eql(stored.manifest_sha256)) return false;
    if (!result.inputs.milestones_sha256.eql(stored.milestones_sha256)) return false;
    if ((result.inputs.arming_sha256 == null) != (stored.arming_sha256 == null)) return false;
    if (result.inputs.arming_sha256) |h| if (!h.eql(stored.arming_sha256.?)) return false;
    if (result.evidence.len != stored.requirements.len) return false;
    for (result.evidence, 0..) |entry, i| {
        var found = false;
        for (stored.requirements) |req| {
            found = found or (entry.key == req.key and std.mem.eql(u8, entry.subject_actor_id, req.subject_actor_id) and std.mem.eql(u8, entry.producer_actor_id, req.producer_actor_id));
        }
        if (!found) return false;
        for (result.evidence[0..i]) |prior| {
            if (prior.key == entry.key and std.mem.eql(u8, prior.subject_actor_id, entry.subject_actor_id) and std.mem.eql(u8, prior.producer_actor_id, entry.producer_actor_id)) return false;
        }
    }
    if (result.inputs.raw_artifacts.len != stored.raw.len or result.inputs.raw_artifacts.len != stored.collected_refs.len) return false;
    for (result.inputs.raw_artifacts) |ref| {
        if (!std.mem.startsWith(u8, ref.path, "raw/")) return false;
        var file_found = false;
        for (stored.raw) |f| {
            if (std.mem.eql(u8, f.name, ref.path[4..])) file_found = f.bytes == ref.bytes and f.sha256.eql(ref.sha256);
        }
        if (!file_found) return false;
        var metadata_found = false;
        for (stored.collected_refs) |declared| {
            metadata_found = metadata_found or artifactRefEql(ref, declared);
        }
        if (!metadata_found) return false;
    }
    return true;
}

pub const ResultChain = struct {
    arena: std.heap.ArenaAllocator,
    /// Number of trusted results; `latest` is `result.<count-1>.json`.
    count: u32,
    latest: ?vm.Result,
    latest_bytes: ?[]const u8,
    pub fn deinit(self: *ResultChain) void {
        self.arena.deinit();
    }
};

/// Resolve `result.json -> result.1.json -> ...`. Every link must parse,
/// name this attempt, supersede exactly its predecessor and hash the stored
/// inputs as they are now. A gap, a foreign or malformed link, or any hash
/// divergence makes the whole chain untrusted: there is no fallback to an
/// older result.
pub fn resolveResults(allocator: std.mem.Allocator, attempt_dir: fd_t) !ResultChain {
    if (comptime !enabled) return error.UnsupportedPlatform;
    const lease = try lockAttemptObserved(attempt_dir, false, null);
    defer closeFd(lease);
    if (exists(attempt_dir, ".raw-freeze.pending")) return error.PublicationIndeterminate;
    var chain: ResultChain = .{ .arena = std.heap.ArenaAllocator.init(allocator), .count = 0, .latest = null, .latest_bytes = null };
    errdefer chain.deinit();
    const arena = chain.arena.allocator();
    const listing = try list(attempt_dir);
    if (listing.malformed_result_name) return error.ResultChainUntrusted;
    const max = listing.max_result orelse return chain;
    const expected_count = std.math.add(u32, max, 1) catch return error.ResultChainUntrusted;
    if (listing.result_count != expected_count) return error.ResultChainUntrusted;
    const attempt = storedAttempt(arena, attempt_dir) catch return error.ResultChainUntrusted;
    const stored = storedInputs(arena, attempt_dir) catch return error.ResultChainUntrusted;
    var k: u32 = 0;
    while (true) {
        var name: [256]u8 = undefined;
        const bytes = (try readFile(arena, attempt_dir, try resultName(&name, k))) orelse return error.ResultChainUntrusted;
        const result = vm.parseResultLeaky(arena, bytes) catch return error.ResultChainUntrusted;
        verifyResultLink(result, k, chain.latest) catch return error.ResultChainUntrusted;
        if (!boundToStored(result, attempt, stored)) return error.ResultChainUntrusted;
        chain.latest = result;
        chain.latest_bytes = bytes;
        chain.count = k + 1;
        if (k == max) break;
        k += 1;
    }
    return chain;
}

/// What the store knows about a prior attempt, from its trusted files alone.
/// `reason_codes` is owned by `arena`.
pub fn priorState(arena: std.mem.Allocator, run_dir: fd_t, row_id: vm.RowId, attempt_no: u32) !vm.PriorAttemptState {
    if (comptime !enabled) return error.UnsupportedPlatform;
    const dir = openAttemptDir(run_dir, row_id, attempt_no, .must_exist) catch |err| switch (err) {
        error.NotFound => return .none,
        else => return err,
    };
    defer closeFd(dir);
    var chain = try resolveResults(arena, dir);
    defer chain.deinit();
    const result = chain.latest orelse return .unclassified;
    const run_bytes = (try readFile(arena, run_dir, "run.json")) orelse return error.ResultChainUntrusted;
    const run = vm.parseRunLeaky(arena, run_bytes) catch return error.ResultChainUntrusted;
    if (!result.attempt.run_id.eql(run.run_id) or !result.attempt.row_id.eql(row_id) or result.attempt.attempt_no != attempt_no) return error.ResultChainUntrusted;
    const codes = try arena.alloc(vm.ReasonCode, result.reasons.len);
    for (result.reasons, 0..) |r, i| codes[i] = r.code;
    const milestones = try loadMilestones(arena, dir);
    return .{ .classified = .{
        .classification = result.classification,
        .aborted = vm.milestonesTerminal(milestones) == .aborted,
        .reason_codes = codes,
    } };
}

/// Declare attempt `manifest.attempt.attempt_no` for its row: enforces the
/// same-run supersession rule against the prior attempt's trusted result,
/// creates the attempt directory exclusively and publishes `manifest.json`
/// once from the typed value. Returns the attempt directory.
pub fn declareAttempt(allocator: std.mem.Allocator, run_dir: fd_t, run: vm.Run, manifest: vm.Manifest) !fd_t {
    if (comptime !enabled) return error.UnsupportedPlatform;
    try vm.verifyManifest(manifest, run);
    const run_bytes = try serialize(allocator, run);
    defer allocator.free(run_bytes);
    const stored_run = (try readFile(allocator, run_dir, "run.json")) orelse return error.NotFound;
    defer allocator.free(stored_run);
    if (!std.mem.eql(u8, run_bytes, stored_run)) return error.RunCohortMismatch;
    const n = manifest.attempt.attempt_no;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const prior: vm.PriorAttemptState = if (n == 1) .none else try priorState(arena.allocator(), run_dir, manifest.attempt.row_id, n - 1);
    try vm.checkDeclaration(n, prior, manifest.supersession);
    const bytes = try serialize(allocator, manifest);
    defer allocator.free(bytes);
    const dir = try openAttemptDir(run_dir, manifest.attempt.row_id, n, .must_create);
    errdefer closeFd(dir);
    const raw = try openDir(dir, "raw", .must_create);
    closeFd(raw);
    // Never recreate a missing lease inode: that could split flock owners.
    try createAttemptLock(dir);
    try atomicPublish(dir, "manifest.json", bytes);
    return dir;
}

/// `arming.json` is published once, atomically, from the typed value, and
/// must name the attempt whose manifest is stored here.
pub fn publishArming(allocator: std.mem.Allocator, attempt_dir: fd_t, arming: vm.Arming) !void {
    if (comptime !enabled) return error.UnsupportedPlatform;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    if (!arming.attempt.eql(try storedAttempt(arena.allocator(), attempt_dir))) return error.ForeignAttempt;
    const bytes = try serialize(allocator, arming);
    defer allocator.free(bytes);
    try atomicPublish(attempt_dir, "arming.json", bytes);
}

/// Append one milestone. The sequence number must equal the count already
/// recorded, no milestone may follow `collected`/`aborted`, and nothing may
/// be appended once a result exists.
pub fn appendMilestone(allocator: std.mem.Allocator, attempt_dir: fd_t, milestone: vm.Milestone) !void {
    return appendMilestoneObserved(allocator, attempt_dir, milestone, null);
}

// Per-call test rendezvous; not process-global correctness state.
const FreezePhase = enum {
    locking,
    waiting,
    locked,
    hashed,
    before_publish,
    published,
    pending_sync,
    raw_read,
    raw_hash,
    raw_file_sync,
    raw_dir_sync,
    milestone_write,
    milestone_fsync,
    attempt_dir_sync,
    final_ack_sync,
    raw_write,
};
const FreezeHook = struct {
    context: *anyopaque,
    call: *const fn (*anyopaque, FreezePhase) anyerror!void,
};
fn checkpoint(hook: ?FreezeHook, phase: FreezePhase) !void {
    if (builtin.is_test) if (hook) |h| try h.call(h.context, phase);
}

fn appendMilestoneObserved(allocator: std.mem.Allocator, attempt_dir: fd_t, milestone: vm.Milestone, hook: ?FreezeHook) !void {
    if (comptime !enabled) return error.UnsupportedPlatform;
    // Serialize every lifecycle transition, including abort, with raw writers.
    try checkpoint(hook, .locking);
    const freeze_lease = try lockAttemptObserved(attempt_dir, true, hook);
    defer closeFd(freeze_lease);
    if (exists(attempt_dir, ".raw-freeze.pending")) return error.PublicationIndeterminate;
    try checkpoint(hook, .locked);
    // A durable poison marker closes the acknowledgement window: readers
    // reject collected state while publication is in progress, and after a
    // crash or fsync failure if the marker could not be durably removed.
    const collecting = milestone.milestone == .collected;
    if (collecting) {
        try createEmpty(attempt_dir, ".raw-freeze.pending");
        try checkpoint(hook, .pending_sync);
        try check(linux.fsync(attempt_dir));
    }
    var milestone_renamed = false;
    errdefer if (collecting and !milestone_renamed) {
        // No collected milestone was made visible, so the poison marker is
        // only provisional. Best-effort cleanup must never turn a failed
        // collection into a success.
        _ = linux.unlinkat(attempt_dir, ".raw-freeze.pending", 0);
        _ = linux.fsync(attempt_dir);
    };
    if (exists(attempt_dir, "result.json")) return error.AlreadyClassified;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const attempt = try storedAttempt(arena.allocator(), attempt_dir);
    if (!milestone.attempt.eql(attempt)) return error.ForeignAttempt;
    const existing = try loadMilestones(arena.allocator(), attempt_dir);
    if (vm.milestonesTerminal(existing) != null) return error.LifecycleTerminal;
    if (milestone.seq != existing.len) return error.MilestoneSequence;
    var candidate = try arena.allocator().alloc(vm.Milestone, existing.len + 1);
    @memcpy(candidate[0..existing.len], existing);
    candidate[existing.len] = milestone;
    try vm.verifyMilestones(attempt, candidate);
    if (milestone.milestone == .collected) {
        // the collected list must be exactly the frozen raw set
        const raw = try hashRawObserved(arena.allocator(), attempt_dir, true, hook);
        const refs = milestone.raw_artifacts.?;
        if (refs.len != raw.len) return error.CollectedListMismatch;
        for (refs) |ref| {
            var found = false;
            for (raw) |f| if (std.mem.eql(u8, f.name, ref.path[4..])) {
                found = f.bytes == ref.bytes and f.sha256.eql(ref.sha256);
            };
            if (!found) return error.CollectedListMismatch;
        }
    }
    try checkpoint(hook, .hashed);
    // Logical append-only history, atomically replaced as a complete snapshot.
    // An interrupted append cannot expose a complete-looking collected line.
    var history: std.Io.Writer.Allocating = .init(allocator);
    defer history.deinit();
    for (candidate) |item| try vm.writeJson(item, &history.writer);
    var tmp_buffer: [256]u8 = undefined;
    const tmp = try zpath(&tmp_buffer, "milestones.jsonl.{d}.{d}.{d}.tmp", .{ linux.getpid(), monotonicNs(), publish_nonce.fetchAdd(1, .monotonic) });
    const fd = try fdOf(linux.openat(attempt_dir, tmp.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600));
    defer closeFd(fd);
    defer _ = linux.unlinkat(attempt_dir, tmp.ptr, 0);
    try checkpoint(hook, .milestone_write);
    try writeAll(fd, history.written());
    try checkpoint(hook, .milestone_fsync);
    try check(linux.fsync(fd));
    try checkpoint(hook, .before_publish);
    try check(linux.renameat2(attempt_dir, tmp.ptr, attempt_dir, "milestones.jsonl", .{}));
    milestone_renamed = true;
    try checkpoint(hook, .attempt_dir_sync);
    try check(linux.fsync(attempt_dir));
    if (collecting) {
        // The marker is removed only after the new history is durable. If
        // either removal or its acknowledgement fails, leave/recreate the
        // marker so every later reader fails closed.
        try check(linux.unlinkat(attempt_dir, ".raw-freeze.pending", 0));
        checkpoint(hook, .final_ack_sync) catch |err| {
            _ = createEmpty(attempt_dir, ".raw-freeze.pending") catch {};
            _ = linux.fsync(attempt_dir);
            return err;
        };
        const sync_rc = linux.fsync(attempt_dir);
        if (linux.errno(sync_rc) != .SUCCESS) {
            _ = createEmpty(attempt_dir, ".raw-freeze.pending") catch {};
            _ = linux.fsync(attempt_dir);
            return check(sync_rc);
        }
    }
    try checkpoint(hook, .published);
}

/// Borrowed only during withRawWriter's callback. No independently closeable
/// descriptors or copyable owner. Aliases share close state. Do not escape the
/// callback lifetime, use concurrently, or carry this borrowed handle over fork.
pub const RawWriter = opaque {
    pub fn write(self: *RawWriter, bytes: []const u8) !void {
        const owner: *WriterOwner = @ptrCast(@alignCast(self));
        if (owner.closed) return error.WriterClosed;
        try writeAll(owner.fd, bytes);
    }
    pub fn close(self: *RawWriter) void {
        const owner: *WriterOwner = @ptrCast(@alignCast(self));
        if (owner.closed) return;
        owner.closed = true;
        // No LOCK_UN: after fork that could unlock the open file description
        // while a child still owns writable access. Last close releases flock.
        closeFd(owner.fd);
        closeFd(owner.lease);
    }
};
const WriterOwner = struct { fd: fd_t, lease: fd_t, closed: bool = false };

fn regularStat(fd: fd_t, comptime failure: anyerror) !linux.Statx {
    var stat: linux.Statx = undefined;
    try check(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .INO = true, .NLINK = true }, &stat));
    if ((stat.mode & linux.S.IFMT) != linux.S.IFREG or stat.nlink != 1) return failure;
    return stat;
}

// Internal lease metadata, not an A7 artifact/schema. Bind the lease inode to
// its attempt directory as well as to itself: copying/replacing the file or
// moving one attempt's lock into another cannot silently create a new barrier.
fn lockIdentity(buffer: *[256]u8, dir: fd_t, lock: linux.Statx) ![]const u8 {
    var directory: linux.Statx = undefined;
    try check(linux.statx(dir, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .INO = true }, &directory));
    if ((directory.mode & linux.S.IFMT) != linux.S.IFDIR) return error.InvalidLockFile;
    return std.fmt.bufPrint(buffer, "zl4.raw-freeze.v1 {d}:{d}:{d} {d}:{d}:{d}\n", .{ directory.dev_major, directory.dev_minor, directory.ino, lock.dev_major, lock.dev_minor, lock.ino });
}

fn createAttemptLock(dir: fd_t) !void {
    const fd = try fdOf(linux.openat(dir, ".raw-freeze.lock", .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true, .CLOEXEC = true, .NOFOLLOW = true }, 0o600));
    defer closeFd(fd);
    var buffer: [256]u8 = undefined;
    try writeAll(fd, try lockIdentity(&buffer, dir, try regularStat(fd, error.InvalidLockFile)));
    try check(linux.fsync(fd));
    try check(linux.fsync(dir));
}

fn verifyLockIdentity(dir: fd_t, fd: fd_t, stat: linux.Statx) !void {
    var expected_buffer: [256]u8 = undefined;
    const expected = try lockIdentity(&expected_buffer, dir, stat);
    var bytes: [256]u8 = undefined;
    const n = linux.pread(fd, &bytes, bytes.len, 0);
    try check(n);
    if (!std.mem.eql(u8, bytes[0..n], expected)) return error.LockIdentityChanged;
}

fn lockAttemptObserved(attempt_dir: fd_t, exclusive: bool, hook: ?FreezeHook) !fd_t {
    const l = try fdOf(linux.openat(attempt_dir, ".raw-freeze.lock", .{ .ACCMODE = .RDWR, .CLOEXEC = true, .NOFOLLOW = true, .NONBLOCK = true }, 0));
    errdefer closeFd(l);
    const before = try regularStat(l, error.InvalidLockFile);
    try verifyLockIdentity(attempt_dir, l, before);
    const operation = if (exclusive) LOCK_EX else LOCK_SH;
    var blocking = false;
    while (true) {
        const rc = linux.flock(l, operation | (if (blocking) @as(i32, 0) else LOCK_NB));
        if (linux.errno(rc) == .INTR) continue;
        if (!blocking and linux.errno(rc) == .AGAIN) {
            // Test rendezvous occurs only after the kernel actually refuses
            // the lease, not merely before a child might enter flock.
            try checkpoint(hook, .waiting);
            blocking = true;
            continue;
        }
        try check(rc);
        break;
    }
    // Detect replacement while waiting; missing locks are never recreated.
    const current = try fdOf(linux.openat(attempt_dir, ".raw-freeze.lock", .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true, .NONBLOCK = true }, 0));
    defer closeFd(current);
    const after = try regularStat(current, error.InvalidLockFile);
    if (before.ino != after.ino or before.dev_major != after.dev_major or before.dev_minor != after.dev_minor) return error.LockIdentityChanged;
    try verifyLockIdentity(attempt_dir, l, before);
    return l;
}

/// The scope owns both descriptors. Forgotten close is safe: return/error
/// closes both; a stuck callback blocks collection; exit closes OS resources.
/// The attempt namespace must remain store-owned (0700); advisory flock does
/// not defend against arbitrary same-UID filesystem tampering.
pub fn withRawWriter(allocator: std.mem.Allocator, attempt_dir: fd_t, name: [:0]const u8, context: anytype, comptime body: anytype) !void {
    return withRawWriterObserved(allocator, attempt_dir, name, context, body, null, .append);
}

/// As `withRawWriter`, but the raw file must not exist yet: the exclusive
/// create happens under the attempt lease, so two importers of one name
/// cannot both pass an existence probe and append. `error.AlreadyExists`
/// reports the second one.
pub fn withNewRawWriter(allocator: std.mem.Allocator, attempt_dir: fd_t, name: [:0]const u8, context: anytype, comptime body: anytype) !void {
    return withRawWriterObserved(allocator, attempt_dir, name, context, body, null, .create);
}

/// One raw path component shared by writers, imports and reopened sources.
pub fn validRawName(name: []const u8) bool {
    return name.len > 0 and name.len <= 200 and
        std.mem.indexOfScalar(u8, name, '/') == null and
        std.mem.indexOfScalar(u8, name, 0) == null and
        !std.mem.eql(u8, name, ".") and !std.mem.eql(u8, name, "..") and
        !std.mem.endsWith(u8, name, ".tmp");
}

const RawOpenMode = enum { append, create };

fn withRawWriterObserved(allocator: std.mem.Allocator, attempt_dir: fd_t, name: [:0]const u8, context: anytype, comptime body: anytype, hook: ?FreezeHook, mode: RawOpenMode) !void {
    if (comptime !enabled) return error.UnsupportedPlatform;
    if (!validRawName(name)) return error.InvalidRawName;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    // A callback may append in multiple writes. Keep the exclusive lease for
    // its whole borrowed-writer lifetime so provisional raw snapshots never
    // observe a file while that callback is still changing it.
    const lease = try lockAttemptObserved(attempt_dir, true, hook);
    var transferred = false;
    defer if (!transferred) closeFd(lease);
    if (exists(attempt_dir, ".raw-freeze.pending")) return error.PublicationIndeterminate;
    if (vm.milestonesTerminal(try loadMilestones(arena.allocator(), attempt_dir)) != null or exists(attempt_dir, "result.json")) return error.RawFrozen;
    const raw = try openDir(attempt_dir, "raw", .must_exist);
    defer closeFd(raw);
    const fd = try fdOf(linux.openat(raw, name.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = mode == .create, .APPEND = true, .CLOEXEC = true, .NOFOLLOW = true, .NONBLOCK = true }, 0o600));
    var owner: WriterOwner = .{ .fd = fd, .lease = lease };
    const writer: *RawWriter = @ptrCast(&owner);
    transferred = true;
    defer writer.close();
    _ = try regularStat(fd, error.RawNotRegularFile);
    try checkpoint(hook, .raw_write);
    try body(context, writer);
}

pub const RawFile = struct { name: []const u8, bytes: u64, sha256: vm.Sha256Hex };

/// One borrowed context per collected entry, never one retained fd per file.
/// The caller holds attempt/raw directory descriptors through classification.
pub const ArtifactSource = struct {
    attempt: fd_t,
    raw: fd_t,
    name: [:0]const u8,
    directory: linux.Statx,
    expected: linux.Statx,
    active: ?fd_t = null,

    fn snapshot(fd: fd_t) !linux.Statx {
        var s: linux.Statx = undefined;
        try check(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .INO = true, .NLINK = true, .SIZE = true, .MTIME = true, .CTIME = true }, &s));
        if (!s.mask.TYPE or !s.mask.INO or !s.mask.NLINK or !s.mask.SIZE or !s.mask.MTIME or !s.mask.CTIME) return error.ArtifactIdentityUnavailable;
        return s;
    }
    fn same(a: linux.Statx, b: linux.Statx) bool {
        return a.ino == b.ino and a.dev_major == b.dev_major and a.dev_minor == b.dev_minor and a.mode == b.mode and a.nlink == b.nlink and a.size == b.size and std.meta.eql(a.mtime, b.mtime) and std.meta.eql(a.ctime, b.ctime);
    }
    fn directoryCheck(self: *ArtifactSource) !void {
        const named = try openDir(self.attempt, "raw", .must_exist);
        defer closeFd(named);
        if (!same(self.directory, try snapshot(named)) or !same(self.directory, try snapshot(self.raw))) return error.ArtifactChanged;
    }
    fn openFile(self: *ArtifactSource) !fd_t {
        try self.directoryCheck();
        const fd = try fdOf(linux.openat(self.raw, self.name.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true, .NONBLOCK = true }, 0));
        errdefer closeFd(fd);
        _ = try regularStat(fd, error.RawNotRegularFile);
        if (!same(self.expected, try snapshot(fd))) return error.ArtifactChanged;
        return fd;
    }
    pub fn init(attempt: fd_t, raw: fd_t, name: [:0]const u8) !ArtifactSource {
        if (comptime !enabled) return error.UnsupportedPlatform;
        if (!validRawName(name)) return error.InvalidRawName;
        const fd = try fdOf(linux.openat(raw, name.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true, .NONBLOCK = true }, 0));
        defer closeFd(fd);
        _ = try regularStat(fd, error.RawNotRegularFile);
        var self: ArtifactSource = .{ .attempt = attempt, .raw = raw, .name = name, .directory = try snapshot(raw), .expected = try snapshot(fd) };
        try self.directoryCheck();
        return self;
    }
    pub fn source(self: *ArtifactSource) vm.artifact_reader.Source {
        return .{ .ctx = self, .openFn = open };
    }
    fn open(ctx: *anyopaque) anyerror!vm.artifact_reader.Reader {
        const self: *ArtifactSource = @ptrCast(@alignCast(ctx));
        if (self.active != null) return error.ReaderAlreadyOpen;
        self.active = try self.openFile();
        return .{ .external = .{ .ctx = self, .readFn = read, .closeFn = close } };
    }
    fn read(ctx: *anyopaque, buffer: []u8) anyerror!usize {
        const self: *ArtifactSource = @ptrCast(@alignCast(ctx));
        while (true) {
            const n = linux.read(self.active orelse return error.ReaderClosed, buffer.ptr, buffer.len);
            if (linux.errno(n) == .INTR) continue;
            try check(n);
            return n;
        }
    }
    fn close(ctx: *anyopaque) anyerror!void {
        const self: *ArtifactSource = @ptrCast(@alignCast(ctx));
        const fd = self.active orelse return error.ReaderClosed;
        defer {
            closeFd(fd);
            self.active = null;
        }
        if (!same(self.expected, try snapshot(fd))) return error.ArtifactChanged;
        const named = try self.openFile();
        defer closeFd(named);
    }
};

/// Arena-owned inputs, opaque source contexts and names. The arena and both
/// borrowed directory descriptors must outlive every reader/classification.
/// Partial allocations on error are reclaimed when the caller destroys its arena.
pub fn artifactInputsLeaky(allocator: std.mem.Allocator, attempt: fd_t, raw: fd_t, refs: []const vm.ArtifactRef) ![]vm.ArtifactInput {
    const inputs = try allocator.alloc(vm.ArtifactInput, refs.len);
    const contexts = try allocator.alloc(ArtifactSource, refs.len);
    for (refs, 0..) |ref, i| {
        if (!std.mem.startsWith(u8, ref.path, "raw/")) return error.InvalidRawName;
        const name = try allocator.dupeZ(u8, ref.path[4..]);
        contexts[i] = try ArtifactSource.init(attempt, raw, name);
        inputs[i] = .{ .ref = ref, .source = contexts[i].source() };
    }
    return inputs;
}

const RawHasher = struct {
    allocator: std.mem.Allocator,
    raw: fd_t,
    sync: bool,
    hook: ?FreezeHook = null,
    files: std.ArrayList(RawFile) = .empty,
    fn visit(self: *RawHasher, e: DirEntry) !void {
        _ = e.kind; // d_type may legally be DT_UNKNOWN; inspect the opened fd.
        var zname: [256]u8 = undefined;
        const z = try zpath(&zname, "{s}", .{e.name});
        const fd = try fdOf(linux.openat(self.raw, z.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true, .NONBLOCK = true }, 0));
        defer closeFd(fd);
        _ = try regularStat(fd, error.RawNotRegularFile);
        if (self.sync) {
            try checkpoint(self.hook, .raw_file_sync);
            try check(linux.fsync(fd));
        }
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        var bytes: u64 = 0;
        var chunk: [65536]u8 = undefined;
        while (true) {
            try checkpoint(self.hook, .raw_read);
            const n = linux.read(fd, &chunk, chunk.len);
            try check(n);
            if (n == 0) break;
            bytes = try std.math.add(u64, bytes, n);
            hasher.update(chunk[0..n]);
        }
        try checkpoint(self.hook, .raw_hash);
        var digest: [32]u8 = undefined;
        hasher.final(&digest);
        try self.files.append(self.allocator, .{ .name = try self.allocator.dupe(u8, e.name), .bytes = bytes, .sha256 = vm.Sha256Hex.fromBytes(&digest) });
    }
};

fn hashRawObserved(allocator: std.mem.Allocator, attempt_dir: fd_t, sync: bool, hook: ?FreezeHook) ![]RawFile {
    const raw = try openDir(attempt_dir, "raw", .must_exist);
    defer closeFd(raw);
    var h: RawHasher = .{ .allocator = allocator, .raw = raw, .sync = sync, .hook = hook };
    errdefer {
        for (h.files.items) |f| allocator.free(f.name);
        h.files.deinit(allocator);
    }
    try forEachEntry(raw, &h, RawHasher.visit);
    if (sync) {
        try checkpoint(hook, .raw_dir_sync);
        try check(linux.fsync(raw));
    }
    return h.files.toOwnedSlice(allocator);
}

fn hashRaw(allocator: std.mem.Allocator, attempt_dir: fd_t, sync: bool) ![]RawFile {
    return hashRawObserved(allocator, attempt_dir, sync, null);
}

/// Provisional snapshot only: this does not freeze or publish anything. The
/// caller adds producer/clock/role/evidence metadata to form ArtifactRefs.
/// appendMilestone(.collected) takes the exclusive lease and re-hashes and
/// validates the complete quiescent set before making those hashes authoritative.
/// Any writer between this snapshot and that barrier forces a mismatch rather
/// than letting stale hashes become collected evidence.
pub fn collectRaw(allocator: std.mem.Allocator, attempt_dir: fd_t) ![]RawFile {
    if (comptime !enabled) return error.UnsupportedPlatform;
    // This is only a provisional snapshot, but it must still be serialized
    // with writers and lifecycle transitions. The exclusive collected
    // milestone can therefore wait for this lease without racing the hash.
    const lease = try lockAttemptObserved(attempt_dir, false, null);
    defer closeFd(lease);
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    // A durable marker means a prior collection may have published its
    // milestone without completing the final acknowledgement. Preserve the
    // fail-closed reader behavior even after this shared lease is acquired.
    if (exists(attempt_dir, ".raw-freeze.pending")) return error.PublicationIndeterminate;
    // Re-check after acquiring the lease: a collection may have completed
    // while this call was waiting. Never expose a post-collected snapshot.
    if (vm.milestonesTerminal(try loadMilestones(arena.allocator(), attempt_dir)) != null or exists(attempt_dir, "result.json")) return error.RawFrozen;
    return hashRaw(allocator, attempt_dir, true);
}

pub fn freeRaw(allocator: std.mem.Allocator, files: []RawFile) void {
    for (files) |f| allocator.free(f.name);
    allocator.free(files);
}

/// Shared by publication and disk resolution: untrusted writers cannot bypass
/// re-derivation rules. Source commits may change when correcting an analyzer.
fn verifyResultLink(result: vm.Result, index: u32, prior: ?vm.Result) !void {
    try vm.verifyResult(result);
    const expected_prev: ?u32 = if (index == 0) null else index - 1;
    if (result.supersedes_result != expected_prev) return error.ResultSupersessionNotAdjacent;
    if (prior) |previous| {
        if (result.analyzer.version <= previous.analyzer.version) return error.AnalyzerVersionNotIncreased;
    } else if (index != 0) return error.ResultSupersessionNotAdjacent;
}

/// Publish the classification commit marker for this attempt. The result
/// must bind the current stored inputs and extend the trusted chain. A numbered
/// correction names k-1, explains its correction, and increases analyzer version.
pub fn publishResult(allocator: std.mem.Allocator, attempt_dir: fd_t, result: vm.Result) !void {
    if (comptime !enabled) return error.UnsupportedPlatform;
    try vm.verifyResult(result);
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    if (vm.milestonesTerminal(try loadMilestones(arena.allocator(), attempt_dir)) == null) return error.AttemptNotTerminal;
    const attempt = try storedAttempt(arena.allocator(), attempt_dir);
    const stored = try storedInputs(arena.allocator(), attempt_dir);
    if (!boundToStored(result, attempt, stored)) return error.ResultNotBoundToAttempt;
    var chain = try resolveResults(allocator, attempt_dir);
    defer chain.deinit();
    const k = chain.count;
    try verifyResultLink(result, k, chain.latest);
    const bytes = try serialize(allocator, result);
    defer allocator.free(bytes);
    var name: [256]u8 = undefined;
    try atomicPublish(attempt_dir, try resultName(&name, k), bytes);
}

// ---------------------------------------------------------------------------
// reader
// ---------------------------------------------------------------------------

pub const AttemptFiles = struct {
    manifest: ?[]u8,
    arming: ?[]u8,
    milestones: ?[]u8,
    /// Bytes of the latest trusted result, re-hashed against the stored
    /// inputs; `null` means unclassified.
    result: ?[]u8,
    result_index: ?u32,
    /// A temporary file is present; it is not evidence.
    pending_tmp: bool,

    pub fn classified(self: AttemptFiles) bool {
        return self.result != null;
    }
    pub fn deinit(self: AttemptFiles, allocator: std.mem.Allocator) void {
        if (self.manifest) |b| allocator.free(b);
        if (self.arming) |b| allocator.free(b);
        if (self.milestones) |b| allocator.free(b);
        if (self.result) |b| allocator.free(b);
    }
};

/// Read the attempt's authoritative files. Temporary files are never read;
/// an untrusted result chain is an error, never an older result.
pub fn readAttempt(allocator: std.mem.Allocator, attempt_dir: fd_t) !AttemptFiles {
    if (comptime !enabled) return error.UnsupportedPlatform;
    const lease = try lockAttemptObserved(attempt_dir, false, null);
    defer closeFd(lease);
    if (exists(attempt_dir, ".raw-freeze.pending")) return error.PublicationIndeterminate;
    var files: AttemptFiles = .{ .manifest = null, .arming = null, .milestones = null, .result = null, .result_index = null, .pending_tmp = false };
    errdefer files.deinit(allocator);
    files.manifest = try readFile(allocator, attempt_dir, "manifest.json");
    files.arming = try readFile(allocator, attempt_dir, "arming.json");
    files.milestones = try readFile(allocator, attempt_dir, "milestones.jsonl");
    files.pending_tmp = (try list(attempt_dir)).pending_tmp;
    var chain = try resolveResults(allocator, attempt_dir);
    defer chain.deinit();
    if (chain.latest_bytes) |b| {
        files.result = try allocator.dupe(u8, b);
        files.result_index = chain.count - 1;
    }
    return files;
}

// ---------------------------------------------------------------------------
// Linux fixtures
// ---------------------------------------------------------------------------

const t = std.testing;
const fx = vm.fixtures;

fn removeTree(dir: fd_t) void {
    var buffer: [16384]u8 align(8) = undefined;
    while (true) {
        _ = linux.lseek(dir, 0, 0);
        const n = linux.getdents64(dir, &buffer, buffer.len);
        if (linux.errno(n) != .SUCCESS or n == 0) break;
        var offset: usize = 0;
        var removed_any = false;
        while (offset < n) {
            const entry: *align(1) const linux.dirent64 = @ptrCast(&buffer[offset]);
            const name_ptr: [*:0]const u8 = @ptrCast(&buffer[offset + @offsetOf(linux.dirent64, "name")]);
            const name = std.mem.span(name_ptr);
            offset += entry.reclen;
            if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            removed_any = true;
            if (entry.type == linux.DT.DIR) {
                const rc = linux.openat(dir, name_ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
                if (linux.errno(rc) == .SUCCESS) {
                    const child: fd_t = @intCast(rc);
                    removeTree(child);
                    closeFd(child);
                }
                _ = linux.unlinkat(dir, name_ptr, linux.AT.REMOVEDIR);
            } else {
                _ = linux.unlinkat(dir, name_ptr, 0);
            }
        }
        if (!removed_any) break;
    }
}

const TempRoot = struct {
    path: [256]u8,
    len: usize,
    fd: fd_t,
    fn init() !TempRoot {
        var root: TempRoot = undefined;
        const path = try std.fmt.bufPrintZ(&root.path, "/tmp/zl4-validation-store-{d}-{d}", .{ linux.getpid(), monotonicNs() });
        root.len = path.len;
        if (linux.errno(linux.mkdir(path.ptr, 0o700)) != .SUCCESS) return error.TestDirectoryFailed;
        root.fd = try fdOf(linux.openat(linux.AT.FDCWD, path.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0));
        return root;
    }
    fn deinit(self: *TempRoot) void {
        removeTree(self.fd);
        closeFd(self.fd);
        _ = linux.rmdir(self.path[0..self.len :0].ptr);
    }
};

/// Bypass the store to simulate post-classification mutation.
fn tamper(dir: fd_t, name: [:0]const u8, bytes: []const u8) !void {
    const fd = try fdOf(linux.openat(dir, name.ptr, .{ .ACCMODE = .WRONLY, .APPEND = true, .CLOEXEC = true }, 0));
    defer closeFd(fd);
    try writeAll(fd, bytes);
}

fn createEmpty(dir: fd_t, name: [:0]const u8) !void {
    const fd = try fdOf(linux.openat(dir, name.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600));
    closeFd(fd);
}

const Loaded = struct {
    arena: std.heap.ArenaAllocator,
    files: AttemptFiles,
    run: vm.Run,
    run_bytes: []const u8,
    manifest: vm.Manifest,
    arming: ?vm.Arming,
    milestones: []vm.Milestone,
    artifacts: []vm.ArtifactInput,
    raw_dir: ?fd_t = null,

    fn deinit(self: *Loaded, allocator: std.mem.Allocator) void {
        if (self.raw_dir) |fd| closeFd(fd);
        self.files.deinit(allocator);
        self.arena.deinit();
    }
    fn input(self: *const Loaded, supersedes: ?u32) vm.ClassifyInput {
        return .{
            .run = self.run,
            .run_bytes = self.run_bytes,
            .manifest = self.manifest,
            .manifest_bytes = self.files.manifest.?,
            .arming = self.arming,
            .arming_bytes = self.files.arming,
            .milestones = self.milestones,
            .milestones_bytes = self.files.milestones.?,
            .artifacts = self.artifacts,
            .classified = .{ .realtime_ns = 1, .monotonic_ns = 2_000, .boottime_ns = 3 },
            .analyzer_source_commit = fx.commit,
            .supersedes_result = supersedes,
        };
    }
};

/// Load an attempt back exactly as an analyzer does.
fn load(gpa: std.mem.Allocator, run_dir: fd_t, attempt_dir: fd_t) !Loaded {
    var loaded: Loaded = .{
        .arena = std.heap.ArenaAllocator.init(gpa),
        .files = undefined,
        .run = undefined,
        .run_bytes = undefined,
        .manifest = undefined,
        .arming = null,
        .milestones = &.{},
        .artifacts = &.{},
    };
    errdefer loaded.arena.deinit();
    const arena = loaded.arena.allocator();
    loaded.files = try readAttempt(gpa, attempt_dir);
    errdefer loaded.files.deinit(gpa);
    loaded.run_bytes = (try readFile(arena, run_dir, "run.json")).?;
    loaded.run = try vm.parseRunLeaky(arena, loaded.run_bytes);
    loaded.manifest = try vm.parseManifestLeaky(arena, loaded.files.manifest.?, loaded.run);
    if (loaded.files.arming) |bytes| loaded.arming = try vm.parseArmingLeaky(arena, bytes);
    loaded.milestones = try vm.parseMilestonesLeaky(arena, loaded.files.milestones.?);
    if (vm.milestonesTerminal(loaded.milestones) == .collected) {
        const refs = loaded.milestones[loaded.milestones.len - 1].raw_artifacts.?;
        const raw = try openDir(attempt_dir, "raw", .must_exist);
        errdefer closeFd(raw);
        loaded.raw_dir = raw;
        loaded.artifacts = try artifactInputsLeaky(arena, attempt_dir, raw, refs);
        // Fixture boot labels are explicit; production probes only source bytes.
        for (loaded.artifacts) |*artifact| artifact.boot_id = fx.boot_id;
    }
    return loaded;
}

fn appendRaw(gpa: std.mem.Allocator, attempt_dir: fd_t, name: [:0]const u8, bytes: []const u8) !void {
    try withRawWriter(gpa, attempt_dir, name, bytes, struct {
        fn write(data: []const u8, writer: *RawWriter) !void {
            try writer.write(data);
        }
    }.write);
}

fn rawRef(files: []const RawFile, name: []const u8, producer: []const u8, subjects: []const []const u8, role: vm.ArtifactRole, keys: []const vm.EvidenceKey, path: []const u8) !vm.ArtifactRef {
    for (files) |f| if (std.mem.eql(u8, f.name, name)) return .{
        .path = path,
        .bytes = f.bytes,
        .sha256 = f.sha256,
        .producer_actor_id = producer,
        .subject_actor_ids = subjects,
        .clock_domain = if (role == .evidence) .monotonic else .none,
        .role = role,
        .evidence_keys = keys,
    };
    return error.NotFound;
}

const StoreFixture = struct {
    run_dir: fd_t,
    attempt_dir: fd_t,
    rows: []vm.RowEntry,
    fn deinit(self: StoreFixture, gpa: std.mem.Allocator) void {
        closeFd(self.attempt_dir);
        closeFd(self.run_dir);
        gpa.free(self.rows);
    }
    fn collected(self: StoreFixture, refs: []const vm.ArtifactRef) vm.Milestone {
        return fx.milestone(fx.manifest(self.rows[0]).attempt, .collected, 4, refs);
    }
};

fn setupStopped(gpa: std.mem.Allocator, root: fd_t) !StoreFixture {
    var slugs: [256]u8 = undefined;
    const specs = [_]vm.RowSpec{fx.spec(.zc4, 0)};
    const rows = try vm.declareRows(gpa, &specs, &slugs);
    errdefer gpa.free(rows);
    rows[0].row_slug = "fixture"; // survives this helper's stack frame
    const run = fx.run(rows);
    const run_dir = try createRun(gpa, root, run);
    errdefer closeFd(run_dir);
    const manifest = fx.manifest(rows[0]);
    const attempt = try declareAttempt(gpa, run_dir, run, manifest);
    errdefer closeFd(attempt);
    try appendMilestone(gpa, attempt, fx.milestone(manifest.attempt, .declared, 0, null));
    const bins = fx.binaries(4);
    try publishArming(gpa, attempt, fx.arming(manifest, &bins));
    try appendMilestone(gpa, attempt, fx.milestone(manifest.attempt, .armed, 1, null));
    try appendMilestone(gpa, attempt, fx.milestone(manifest.attempt, .started, 2, null));
    try appendMilestone(gpa, attempt, fx.milestone(manifest.attempt, .stopped, 3, null));
    return .{ .run_dir = run_dir, .attempt_dir = attempt, .rows = rows };
}

fn setupCollected(gpa: std.mem.Allocator, root: fd_t) !StoreFixture {
    const setup = try setupStopped(gpa, root);
    errdefer setup.deinit(gpa);
    const attempt = setup.attempt_dir;
    try appendRaw(gpa, attempt, "gen0.rr", fx.a8Text("0"));
    try appendRaw(gpa, attempt, "process.json", fx.process_json);
    const raw = try collectRaw(gpa, attempt);
    defer freeRaw(gpa, raw);
    const refs = [_]vm.ArtifactRef{
        try rawRef(raw, "gen0.rr", "gen0", &fx.subject_gen0, .evidence, &fx.a8_keys, "raw/gen0.rr"),
        try rawRef(raw, "process.json", "proxy", &fx.subject_proxy, .proxy_process_provenance, &fx.no_keys, "raw/process.json"),
    };
    try appendMilestone(gpa, attempt, setup.collected(&refs));
    return setup;
}

test "linux: sparse raw archive beyond 1 GiB classifies with lazy bounded readers" {
    if (comptime !enabled) return error.SkipZigTest;
    var root = try TempRoot.init();
    defer root.deinit();
    const setup = try setupStopped(t.allocator, root.fd);
    defer setup.deinit(t.allocator);
    try appendRaw(t.allocator, setup.attempt_dir, "gen0.rr", fx.a8Text("0"));
    try appendRaw(t.allocator, setup.attempt_dir, "process.json", fx.process_json);
    const raw = try openDir(setup.attempt_dir, "raw", .must_exist);
    defer closeFd(raw);
    const fd = try fdOf(linux.openat(raw, "data.bin", .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600));
    defer closeFd(fd);
    try check(linux.ftruncate(fd, (1 << 30) + 17));
    const files = try collectRaw(t.allocator, setup.attempt_dir);
    defer freeRaw(t.allocator, files);
    const refs = [_]vm.ArtifactRef{
        try rawRef(files, "gen0.rr", "gen0", &fx.subject_gen0, .evidence, &fx.a8_keys, "raw/gen0.rr"),
        try rawRef(files, "process.json", "proxy", &fx.subject_proxy, .proxy_process_provenance, &fx.no_keys, "raw/process.json"),
        try rawRef(files, "data.bin", "proxy", &fx.subject_proxy, .evidence, &fx.no_keys, "raw/data.bin"),
    };
    try appendMilestone(t.allocator, setup.attempt_dir, setup.collected(&refs));
    var loaded = try load(t.allocator, setup.run_dir, setup.attempt_dir);
    defer loaded.deinit(t.allocator);
    for (loaded.artifacts) |a| try t.expect(a.content.len == 0 and a.source != null);
    const result = try vm.classifyAttempt(t.allocator, loaded.input(null));
    defer result.deinit(t.allocator);
    try t.expectEqual(vm.Classification.pass, result.result.classification);
    try publishResult(t.allocator, setup.attempt_dir, result.result);
    var source = try ArtifactSource.init(setup.attempt_dir, raw, "data.bin");
    var reader = try source.source().open();
    try t.expectError(error.ReaderAlreadyOpen, source.source().open());
    try check(linux.ftruncate(fd, 7));
    try t.expectError(error.ArtifactChanged, reader.close());
    try t.expect(source.active == null);
    try t.expectError(error.ArtifactChanged, source.source().open());
}

// Linux regression harness: pipes establish order; poll deadlines are watchdogs,
// never sleeps used to manufacture a race. Each child is killed/reaped on error.
const TestChannel = struct {
    input: fd_t,
    output: fd_t,
    fn send(self: TestChannel, byte: u8) !void {
        try writeAll(self.output, &.{byte});
    }
    fn receive(self: TestChannel) !u8 {
        var events = [_]linux.pollfd{.{ .fd = self.input, .events = linux.POLL.IN, .revents = 0 }};
        const rc = linux.poll(&events, 1, 5_000);
        try check(rc);
        if (rc == 0) return error.TestTimeout;
        var byte: [1]u8 = undefined;
        const n = linux.read(self.input, &byte, 1);
        try check(n);
        if (n != 1) return error.TestChildClosed;
        return byte[0];
    }
    fn expect(self: TestChannel, byte: u8) !void {
        try t.expectEqual(byte, try self.receive());
    }
    fn quiet(self: TestChannel) !void {
        var events = [_]linux.pollfd{.{ .fd = self.input, .events = linux.POLL.IN, .revents = 0 }};
        const rc = linux.poll(&events, 1, 0);
        try check(rc);
        try t.expectEqual(@as(usize, 0), rc);
    }
};
const TestChild = struct {
    channel: TestChannel,
    pid: linux.pid_t,
    reaped: bool = false,
    fn spawn(context: anytype, comptime body: anytype) !TestChild {
        var up: [2]fd_t = undefined;
        var down: [2]fd_t = undefined;
        try check(linux.pipe2(&up, .{ .CLOEXEC = true }));
        errdefer for (up) |fd| closeFd(fd);
        try check(linux.pipe2(&down, .{ .CLOEXEC = true }));
        errdefer for (down) |fd| closeFd(fd);
        const rc = linux.fork();
        try check(rc);
        if (rc == 0) {
            closeFd(up[0]);
            closeFd(down[1]);
            const channel: TestChannel = .{ .input = down[0], .output = up[1] };
            body(context, channel) catch linux.exit_group(101);
            channel.send('D') catch linux.exit_group(102);
            linux.exit_group(0);
        }
        closeFd(up[1]);
        closeFd(down[0]);
        return .{ .pid = @intCast(rc), .channel = .{ .input = up[0], .output = down[1] } };
    }
    fn join(self: *TestChild) !void {
        try self.channel.expect('D');
        var status: u32 = undefined;
        try check(linux.waitpid(self.pid, &status, 0));
        self.reaped = true;
        try t.expectEqual(@as(u32, 0), status);
    }
    fn kill(self: *TestChild) !void {
        try check(linux.kill(self.pid, .KILL));
        var status: u32 = undefined;
        try check(linux.waitpid(self.pid, &status, 0));
        self.reaped = true;
        try t.expectEqual(@as(u32, @intFromEnum(linux.SIG.KILL)), status & 0x7f);
    }
    fn deinit(self: *TestChild) void {
        if (!self.reaped) {
            _ = linux.kill(self.pid, .KILL);
            var status: u32 = undefined;
            _ = linux.waitpid(self.pid, &status, 0);
        }
        closeFd(self.channel.input);
        closeFd(self.channel.output);
    }
};
const TestWriter = struct {
    dir: fd_t,
    name: [:0]const u8,
    fn child(self: TestWriter, channel: TestChannel) !void {
        try withRawWriter(std.heap.page_allocator, self.dir, self.name, channel, body);
    }
    fn body(channel: TestChannel, writer: *RawWriter) !void {
        try writer.write("a");
        try channel.send('W');
        try channel.expect('R');
        try writer.write("z");
        // Forget normal close deliberately: scope teardown must retain both
        // descriptors until the final write, then release writable fd first.
    }
};
const TestFreezer = struct {
    dir: fd_t,
    milestone: vm.Milestone,
    pause: ?FreezePhase = null,
    fn child(self: TestFreezer, channel: TestChannel) !void {
        var observation: Observation = .{ .channel = channel, .pause = self.pause };
        try appendMilestoneObserved(std.heap.page_allocator, self.dir, self.milestone, .{ .context = &observation, .call = Observation.call });
    }
    const Observation = struct {
        channel: TestChannel,
        pause: ?FreezePhase,
        fn call(ptr: *anyopaque, phase: FreezePhase) !void {
            const self: *Observation = @ptrCast(@alignCast(ptr));
            if (phase == .locking) try self.channel.send('T');
            if (phase == .waiting) try self.channel.send('B');
            if (self.pause == phase) {
                try self.channel.send('H');
                try self.channel.expect('R');
            }
        }
    };
};
fn expectExclusiveBlocked(dir: fd_t) !void {
    const fd = try fdOf(linux.openat(dir, ".raw-freeze.lock", .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0));
    defer closeFd(fd);
    try t.expectError(error.WouldBlock, check(linux.flock(fd, LOCK_EX | LOCK_NB)));
}
fn expectUncollected(dir: fd_t) !void {
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    try t.expect(vm.milestonesTerminal(try loadMilestones(arena.allocator(), dir)) == null);
    try t.expect(!exists(dir, "result.json"));
}
fn testRef(path: []const u8, bytes: []const u8) vm.ArtifactRef {
    return .{ .path = path, .bytes = bytes.len, .sha256 = vm.sha256Hex(bytes), .producer_actor_id = "gen0", .subject_actor_ids = &fx.subject_gen0, .clock_domain = .monotonic, .role = .evidence, .evidence_keys = &.{} };
}

test "linux: two process writers block freeze until both release and every last byte is hashed" {
    if (comptime !enabled) return error.SkipZigTest;
    var root = try TempRoot.init();
    defer root.deinit();
    const setup = try setupStopped(t.allocator, root.fd);
    defer setup.deinit(t.allocator);
    var one = try TestChild.spawn(TestWriter{ .dir = setup.attempt_dir, .name = "one" }, TestWriter.child);
    defer one.deinit();
    try one.channel.expect('W');
    var two = try TestChild.spawn(TestWriter{ .dir = setup.attempt_dir, .name = "two" }, TestWriter.child);
    defer two.deinit();
    // Writers use the exclusive side too: the second writer cannot enter its
    // callback, and therefore cannot expose a partially written snapshot.
    try two.channel.quiet();
    try expectExclusiveBlocked(setup.attempt_dir);
    try one.channel.send('R');
    try one.join();
    try two.channel.expect('W');
    const refs = [_]vm.ArtifactRef{ testRef("raw/one", "az"), testRef("raw/two", "az") };
    var freezer = try TestChild.spawn(TestFreezer{ .dir = setup.attempt_dir, .milestone = setup.collected(&refs) }, TestFreezer.child);
    defer freezer.deinit();
    try freezer.channel.expect('T');
    try freezer.channel.expect('B');
    try expectExclusiveBlocked(setup.attempt_dir);
    try freezer.channel.quiet();
    try expectUncollected(setup.attempt_dir);
    try two.channel.send('R');
    try two.join();
    try freezer.join();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const milestones = try loadMilestones(arena.allocator(), setup.attempt_dir);
    try t.expectEqual(vm.MilestoneKind.collected, vm.milestonesTerminal(milestones).?);
    // collectRaw is provisional and rejects a terminal attempt rather than
    // reopening a post-collected snapshot.
    try t.expectError(error.RawFrozen, collectRaw(t.allocator, setup.attempt_dir));
    try t.expectError(error.RawFrozen, appendRaw(t.allocator, setup.attempt_dir, "one", "late"));
}

test "linux: freezer wins race and late writer rechecks terminal state after exclusive lock" {
    if (comptime !enabled) return error.SkipZigTest;
    var root = try TempRoot.init();
    defer root.deinit();
    const setup = try setupStopped(t.allocator, root.fd);
    defer setup.deinit(t.allocator);
    var freezer = try TestChild.spawn(TestFreezer{ .dir = setup.attempt_dir, .milestone = setup.collected(&.{}), .pause = .before_publish }, TestFreezer.child);
    defer freezer.deinit();
    try freezer.channel.expect('T');
    try freezer.channel.expect('H');
    var late = try TestChild.spawn(setup.attempt_dir, struct {
        fn child(dir: fd_t, channel: TestChannel) !void {
            var observed = channel;
            try t.expectError(error.RawFrozen, withRawWriterObserved(std.heap.page_allocator, dir, "late", {}, body, .{ .context = &observed, .call = call }, .append));
        }
        fn body(_: void, writer: *RawWriter) !void {
            try writer.write("bad");
        }
        fn call(ptr: *anyopaque, phase: FreezePhase) !void {
            const channel: *TestChannel = @ptrCast(@alignCast(ptr));
            if (phase == .waiting) try channel.send('T');
        }
    }.child);
    defer late.deinit();
    try late.channel.expect('T');
    try late.channel.quiet();
    try expectExclusiveBlocked(setup.attempt_dir);
    try expectUncollected(setup.attempt_dir);
    try freezer.channel.send('R');
    try freezer.join();
    try late.join();
    try t.expectError(error.RawFrozen, collectRaw(t.allocator, setup.attempt_dir));
}

test "linux: writer blocks collectRaw until its callback closes" {
    if (comptime !enabled) return error.SkipZigTest;
    var root = try TempRoot.init();
    defer root.deinit();
    const setup = try setupStopped(t.allocator, root.fd);
    defer setup.deinit(t.allocator);
    var writer = try TestChild.spawn(TestWriter{ .dir = setup.attempt_dir, .name = "raw" }, TestWriter.child);
    defer writer.deinit();
    try writer.channel.expect('W');

    var collector = try TestChild.spawn(setup.attempt_dir, struct {
        fn child(dir: fd_t, _: TestChannel) !void {
            const files = try collectRaw(std.heap.page_allocator, dir);
            defer freeRaw(std.heap.page_allocator, files);
            try t.expectEqual(@as(usize, 1), files.len);
            try t.expectEqual(@as(u64, 2), files[0].bytes);
            try t.expect(files[0].sha256.eql(vm.sha256Hex("az")));
        }
    }.child);
    defer collector.deinit();
    // The shared snapshot lease must not enter while the writer's exclusive
    // callback lease is alive.
    try collector.channel.quiet();
    try writer.channel.send('R');
    try writer.join();
    try collector.join();
}

test "linux: exclusive milestone writer blocks collectRaw and terminal recheck rejects it" {
    if (comptime !enabled) return error.SkipZigTest;
    var root = try TempRoot.init();
    defer root.deinit();
    const setup = try setupStopped(t.allocator, root.fd);
    defer setup.deinit(t.allocator);
    var freezer = try TestChild.spawn(TestFreezer{ .dir = setup.attempt_dir, .milestone = setup.collected(&.{}), .pause = .locked }, TestFreezer.child);
    defer freezer.deinit();
    try freezer.channel.expect('T');
    try freezer.channel.expect('H');

    var collector = try TestChild.spawn(setup.attempt_dir, struct {
        fn child(dir: fd_t, _: TestChannel) !void {
            try t.expectError(error.RawFrozen, collectRaw(std.heap.page_allocator, dir));
        }
    }.child);
    defer collector.deinit();
    // The collector must still be waiting on the exclusive milestone lease.
    try collector.channel.quiet();
    try expectExclusiveBlocked(setup.attempt_dir);
    try freezer.channel.send('R');
    try freezer.join();
    try collector.join();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    try t.expectEqual(vm.MilestoneKind.collected, vm.milestonesTerminal(try loadMilestones(arena.allocator(), setup.attempt_dir)).?);
}

test "linux: independent attempts do not interfere across processes" {
    if (comptime !enabled) return error.SkipZigTest;
    var root_a = try TempRoot.init();
    defer root_a.deinit();
    var root_b = try TempRoot.init();
    defer root_b.deinit();
    const a = try setupStopped(t.allocator, root_a.fd);
    defer a.deinit(t.allocator);
    const b = try setupStopped(t.allocator, root_b.fd);
    defer b.deinit(t.allocator);
    var writer = try TestChild.spawn(TestWriter{ .dir = a.attempt_dir, .name = "a" }, TestWriter.child);
    defer writer.deinit();
    try writer.channel.expect('W');
    var freezer = try TestChild.spawn(TestFreezer{ .dir = b.attempt_dir, .milestone = b.collected(&.{}), .pause = .locked }, TestFreezer.child);
    defer freezer.deinit();
    try freezer.channel.expect('T');
    try freezer.channel.expect('H');
    // B holds exclusive while A's writer finishes. Then B can publish while
    // A has a different live writer. Neither direction relies on global state.
    try writer.channel.send('R');
    try writer.join();
    var other = try TestChild.spawn(TestWriter{ .dir = a.attempt_dir, .name = "other" }, TestWriter.child);
    defer other.deinit();
    try other.channel.expect('W');
    try freezer.channel.send('R');
    try freezer.join();
    try other.channel.send('R');
    try other.join();
    try expectUncollected(a.attempt_dir);
}

test "linux: writer SIGKILL releases lease but never publishes collection" {
    if (comptime !enabled) return error.SkipZigTest;
    var root = try TempRoot.init();
    defer root.deinit();
    const setup = try setupStopped(t.allocator, root.fd);
    defer setup.deinit(t.allocator);
    var writer = try TestChild.spawn(TestWriter{ .dir = setup.attempt_dir, .name = "one" }, TestWriter.child);
    defer writer.deinit();
    try writer.channel.expect('W');
    try expectExclusiveBlocked(setup.attempt_dir);
    try writer.kill();
    try expectUncollected(setup.attempt_dir);
    const wrong = [_]vm.ArtifactRef{testRef("raw/one", "az")};
    try t.expectError(error.CollectedListMismatch, appendMilestone(t.allocator, setup.attempt_dir, setup.collected(&wrong)));
    try expectUncollected(setup.attempt_dir);
    const actual = [_]vm.ArtifactRef{testRef("raw/one", "a")};
    try appendMilestone(t.allocator, setup.attempt_dir, setup.collected(&actual));
    try t.expectError(error.RawFrozen, appendRaw(t.allocator, setup.attempt_dir, "one", "z"));
}

test "linux: collector SIGKILL before commit leaves uncollected and releases exclusive lease" {
    if (comptime !enabled) return error.SkipZigTest;
    inline for (.{ FreezePhase.locked, FreezePhase.hashed, FreezePhase.before_publish }) |phase| {
        var root = try TempRoot.init();
        defer root.deinit();
        const setup = try setupStopped(t.allocator, root.fd);
        defer setup.deinit(t.allocator);
        var freezer = try TestChild.spawn(TestFreezer{ .dir = setup.attempt_dir, .milestone = setup.collected(&.{}), .pause = phase }, TestFreezer.child);
        defer freezer.deinit();
        try freezer.channel.expect('T');
        try freezer.channel.expect('H');
        try expectExclusiveBlocked(setup.attempt_dir);
        try expectUncollected(setup.attempt_dir);
        try freezer.kill();
        try expectUncollected(setup.attempt_dir);
        if (phase == .locked) {
            // No publication began; the OS released the lease on death.
            try appendRaw(t.allocator, setup.attempt_dir, "after-crash", "retained");
            const refs = [_]vm.ArtifactRef{testRef("raw/after-crash", "retained")};
            try appendMilestone(t.allocator, setup.attempt_dir, setup.collected(&refs));
        } else {
            // Publication began and left durable poison. No recovery is inferred.
            try t.expectError(error.PublicationIndeterminate, readAttempt(t.allocator, setup.attempt_dir));
            try t.expectError(error.PublicationIndeterminate, appendRaw(t.allocator, setup.attempt_dir, "after-crash", "retained"));
            try t.expectError(error.PublicationIndeterminate, appendMilestone(t.allocator, setup.attempt_dir, setup.collected(&.{})));
        }
    }
}

test "linux: writer aliases close together and error unwinding releases both resources" {
    if (comptime !enabled) return error.SkipZigTest;
    var root = try TempRoot.init();
    defer root.deinit();
    const setup = try setupStopped(t.allocator, root.fd);
    defer setup.deinit(t.allocator);
    try t.expectError(error.CallbackFailure, withRawWriter(t.allocator, setup.attempt_dir, "closed", {}, struct {
        fn body(_: void, writer: *RawWriter) !void {
            const alias = writer;
            try writer.write("a");
            alias.close();
            writer.close();
            try t.expectError(error.WriterClosed, alias.write("bad"));
            return error.CallbackFailure;
        }
    }.body));
    try t.expectError(error.CallbackFailure, withRawWriter(t.allocator, setup.attempt_dir, "unwind", {}, struct {
        fn body(_: void, writer: *RawWriter) !void {
            try writer.write("a");
            return error.CallbackFailure;
        }
    }.body));
    const refs = [_]vm.ArtifactRef{ testRef("raw/closed", "a"), testRef("raw/unwind", "a") };
    try appendMilestone(t.allocator, setup.attempt_dir, setup.collected(&refs));
}

test "linux: lock inode rejects symlinks hardlinks nonregular files and missing identity" {
    if (comptime !enabled) return error.SkipZigTest;
    var root = try TempRoot.init();
    defer root.deinit();
    const setup = try setupStopped(t.allocator, root.fd);
    defer setup.deinit(t.allocator);
    const dir = setup.attempt_dir;
    try check(linux.renameat2(dir, ".raw-freeze.lock", dir, "original-lock", .{}));
    try t.expectError(error.NotFound, appendRaw(t.allocator, dir, "one", "bad"));
    try t.expect(!exists(dir, ".raw-freeze.lock"));
    // Even a byte-for-byte replacement is a different, unregistered inode.
    const saved = (try readFile(t.allocator, dir, "original-lock")).?;
    defer t.allocator.free(saved);
    try atomicPublish(dir, ".raw-freeze.lock", saved);
    try t.expectError(error.LockIdentityChanged, appendRaw(t.allocator, dir, "one", "bad"));
    try check(linux.unlinkat(dir, ".raw-freeze.lock", 0));
    try check(linux.symlinkat("original-lock", dir, ".raw-freeze.lock"));
    try t.expectError(error.SymlinkNotAllowed, appendRaw(t.allocator, dir, "one", "bad"));
    try t.expectError(error.SymlinkNotAllowed, appendMilestone(t.allocator, dir, setup.collected(&.{})));
    try check(linux.unlinkat(dir, ".raw-freeze.lock", 0));
    try check(linux.linkat(dir, "original-lock", dir, ".raw-freeze.lock", 0));
    try t.expectError(error.InvalidLockFile, appendRaw(t.allocator, dir, "one", "bad"));
    try check(linux.unlinkat(dir, ".raw-freeze.lock", 0));
    try check(linux.mknodat(dir, ".raw-freeze.lock", linux.S.IFIFO | 0o600, 0));
    try t.expectError(error.InvalidLockFile, appendRaw(t.allocator, dir, "one", "bad"));
    try check(linux.unlinkat(dir, ".raw-freeze.lock", 0));
    try check(linux.mkdirat(dir, ".raw-freeze.lock", 0o700));
    try t.expectError(error.IsDirectory, appendMilestone(t.allocator, dir, setup.collected(&.{})));
    try check(linux.unlinkat(dir, ".raw-freeze.lock", linux.AT.REMOVEDIR));
    try check(linux.renameat2(dir, "original-lock", dir, ".raw-freeze.lock", .{}));
    try appendMilestone(t.allocator, dir, setup.collected(&.{}));
}

test "linux: raw symlink fifo directory and hardlink cannot become frozen evidence" {
    if (comptime !enabled) return error.SkipZigTest;
    var root = try TempRoot.init();
    defer root.deinit();
    const setup = try setupStopped(t.allocator, root.fd);
    defer setup.deinit(t.allocator);
    const dir = setup.attempt_dir;
    const raw = try openDir(dir, "raw", .must_exist);
    defer closeFd(raw);
    try check(linux.symlinkat("../manifest.json", raw, "bad"));
    try t.expectError(error.SymlinkNotAllowed, appendRaw(t.allocator, dir, "bad", "bad"));
    try t.expectError(error.SymlinkNotAllowed, appendMilestone(t.allocator, dir, setup.collected(&.{})));
    try expectUncollected(dir);
    try check(linux.unlinkat(raw, "bad", 0));
    try check(linux.mknodat(raw, "bad", linux.S.IFIFO | 0o600, 0));
    // NONBLOCK avoids hanging without a FIFO reader; with a reader, fstat
    // still rejects the FIFO before the callback can write a byte.
    const reader = try fdOf(linux.openat(raw, "bad", .{ .ACCMODE = .RDONLY, .NONBLOCK = true, .CLOEXEC = true }, 0));
    defer closeFd(reader);
    try t.expectError(error.RawNotRegularFile, appendRaw(t.allocator, dir, "bad", "bad"));
    try t.expectError(error.RawNotRegularFile, appendMilestone(t.allocator, dir, setup.collected(&.{})));
    try check(linux.unlinkat(raw, "bad", 0));
    try check(linux.mkdirat(raw, "bad", 0o700));
    try t.expectError(error.IsDirectory, appendRaw(t.allocator, dir, "bad", "bad"));
    try t.expectError(error.RawNotRegularFile, appendMilestone(t.allocator, dir, setup.collected(&.{})));
    try check(linux.unlinkat(raw, "bad", linux.AT.REMOVEDIR));
    try createEmpty(dir, "external");
    try check(linux.linkat(dir, "external", raw, "bad", 0));
    try t.expectError(error.RawNotRegularFile, appendRaw(t.allocator, dir, "bad", "bad"));
    try t.expectError(error.RawNotRegularFile, appendMilestone(t.allocator, dir, setup.collected(&.{})));
    try expectUncollected(dir);
    try check(linux.unlinkat(raw, "bad", 0));
    try appendMilestone(t.allocator, dir, setup.collected(&.{}));
}

test "linux: actual milestone rename failure cannot publish collected and lease is released" {
    if (comptime !enabled) return error.SkipZigTest;
    var root = try TempRoot.init();
    defer root.deinit();
    const setup = try setupStopped(t.allocator, root.fd);
    defer setup.deinit(t.allocator);
    var dir = setup.attempt_dir;
    const original = (try readFile(t.allocator, dir, "milestones.jsonl")).?;
    defer t.allocator.free(original);
    const Fault = struct {
        fn call(ptr: *anyopaque, phase: FreezePhase) !void {
            if (phase != .before_publish) return;
            const d: *fd_t = @ptrCast(@alignCast(ptr));
            try check(linux.renameat2(d.*, "milestones.jsonl", d.*, "saved-history", .{}));
            try check(linux.mkdirat(d.*, "milestones.jsonl", 0o700));
        }
    };
    try t.expectError(error.IsDirectory, appendMilestoneObserved(t.allocator, dir, setup.collected(&.{}), .{ .context = &dir, .call = Fault.call }));
    try check(linux.unlinkat(dir, "milestones.jsonl", linux.AT.REMOVEDIR));
    try check(linux.renameat2(dir, "saved-history", dir, "milestones.jsonl", .{}));
    const after = (try readFile(t.allocator, dir, "milestones.jsonl")).?;
    defer t.allocator.free(after);
    try t.expectEqualStrings(original, after);
    try expectUncollected(dir);
    try appendRaw(t.allocator, dir, "after-failure", "a");
    const refs = [_]vm.ArtifactRef{testRef("raw/after-failure", "a")};
    try appendMilestone(t.allocator, dir, setup.collected(&refs));
}

test "linux: injected collection failures never become trusted collected state" {
    if (comptime !enabled) return error.SkipZigTest;
    const phases = [_]FreezePhase{ .pending_sync, .raw_read, .raw_hash, .raw_file_sync, .raw_dir_sync, .milestone_write, .milestone_fsync, .attempt_dir_sync, .final_ack_sync };
    inline for (phases) |target| {
        var root = try TempRoot.init();
        defer root.deinit();
        const setup = try setupStopped(t.allocator, root.fd);
        defer setup.deinit(t.allocator);
        if (target == .raw_read or target == .raw_hash or target == .raw_file_sync or target == .raw_dir_sync) try appendRaw(t.allocator, setup.attempt_dir, "fault", "x");
        const Fault = struct {
            fn call(ptr: *anyopaque, phase: FreezePhase) !void {
                if (phase == @as(*const FreezePhase, @ptrCast(@alignCast(ptr))).*) return error.InjectedFault;
            }
        };
        var selected = target;
        const result = appendMilestoneObserved(t.allocator, setup.attempt_dir, setup.collected(&.{}), .{ .context = &selected, .call = Fault.call });
        try t.expectError(error.InjectedFault, result);
        if (target == .pending_sync or target == .attempt_dir_sync or target == .final_ack_sync) {
            try t.expectError(error.PublicationIndeterminate, readAttempt(t.allocator, setup.attempt_dir));
            try t.expectError(error.PublicationIndeterminate, resolveResults(t.allocator, setup.attempt_dir));
            try t.expectError(error.PublicationIndeterminate, collectRaw(t.allocator, setup.attempt_dir));
        } else {
            var files = try readAttempt(t.allocator, setup.attempt_dir);
            defer files.deinit(t.allocator);
            try t.expect(!files.classified());
            try expectUncollected(setup.attempt_dir);
        }
    }
}

test "linux: published collected remains frozen through exclusive lease release" {
    if (comptime !enabled) return error.SkipZigTest;
    var root = try TempRoot.init();
    defer root.deinit();
    const setup = try setupStopped(t.allocator, root.fd);
    defer setup.deinit(t.allocator);
    var freezer = try TestChild.spawn(TestFreezer{ .dir = setup.attempt_dir, .milestone = setup.collected(&.{}), .pause = .published }, TestFreezer.child);
    defer freezer.deinit();
    try freezer.channel.expect('T');
    try freezer.channel.expect('H');
    try expectExclusiveBlocked(setup.attempt_dir);
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    try t.expectEqual(vm.MilestoneKind.collected, vm.milestonesTerminal(try loadMilestones(arena.allocator(), setup.attempt_dir)).?);
    try freezer.kill();
    try t.expectError(error.RawFrozen, appendRaw(t.allocator, setup.attempt_dir, "late", "bad"));
}

test "raw writer API hides independently closeable descriptors" {
    try t.expect(@typeInfo(RawWriter) == .@"opaque");
}

test "linux: typed store lifecycle, unique temporaries, raw freeze and trusted classification" {
    if (comptime !enabled) return error.SkipZigTest;
    const gpa = t.allocator;
    var root = try TempRoot.init();
    defer root.deinit();

    const setup = try setupCollected(gpa, root.fd);
    defer {
        closeFd(setup.attempt_dir);
        closeFd(setup.run_dir);
        gpa.free(setup.rows);
    }

    // Typed objects are serialized by the store; no unrelated byte slice is accepted.
    const run_bytes = (try readFile(gpa, setup.run_dir, "run.json")).?;
    defer gpa.free(run_bytes);
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const stored_run = try vm.parseRunLeaky(arena.allocator(), run_bytes);
    try t.expect(stored_run.run_id.eql(fx.run_id));
    try t.expectError(error.AlreadyExists, createRun(gpa, root.fd, fx.run(setup.rows)));

    const manifest = fx.manifest(setup.rows[0]);
    const bins = fx.binaries(4);
    var foreign = fx.arming(manifest, &bins);
    foreign.attempt.attempt_no = 2;
    try t.expectError(error.ForeignAttempt, publishArming(gpa, setup.attempt_dir, foreign));
    try t.expectError(error.AlreadyExists, publishArming(gpa, setup.attempt_dir, fx.arming(manifest, &bins)));
    try t.expectError(error.RawFrozen, appendRaw(gpa, setup.attempt_dir, "late.log", "late"));
    try t.expectError(error.LifecycleTerminal, appendMilestone(gpa, setup.attempt_dir, fx.milestone(manifest.attempt, .collected, 5, &.{})));

    // A temporary belonging to another live writer is never removed.
    try createEmpty(setup.attempt_dir, "note.json.999.1.tmp");
    try atomicPublish(setup.attempt_dir, "note.json", "{}\n");
    try t.expect(exists(setup.attempt_dir, "note.json.999.1.tmp"));
    try t.expect(exists(setup.attempt_dir, "note.json"));
    var before = try readAttempt(gpa, setup.attempt_dir);
    defer before.deinit(gpa);
    try t.expect(before.pending_tmp);
    try t.expect(!before.classified());

    // The classifier reads stored bytes; the store checks the returned result
    // against those same bytes before publishing it.
    var loaded = try load(gpa, setup.run_dir, setup.attempt_dir);
    defer loaded.deinit(gpa);
    const classified = try vm.classifyAttempt(gpa, loaded.input(null));
    defer classified.deinit(gpa);
    try t.expectEqual(vm.Classification.pass, classified.result.classification);
    try publishResult(gpa, setup.attempt_dir, classified.result);

    var after = try readAttempt(gpa, setup.attempt_dir);
    defer after.deinit(gpa);
    try t.expect(after.classified());
    try t.expectEqual(@as(?u32, 0), after.result_index);
    const result = try vm.parseResultLeaky(arena.allocator(), after.result.?);
    try t.expectEqual(vm.Classification.pass, result.classification);
    try t.expect(result.inputs.manifest_sha256.eql(vm.sha256Hex(after.manifest.?)));
    try t.expect(result.inputs.milestones_sha256.eql(vm.sha256Hex(after.milestones.?)));

    // A typed result that contains hashes from unrelated bytes is refused.
    var unrelated = classified.result;
    unrelated.inputs.manifest_sha256 = vm.sha256Hex("not the stored manifest");
    unrelated.supersedes_result = 0;
    unrelated.correction_reason = .{ .defect = "test defect", .correction = "test correction" };
    try t.expectError(error.ResultNotBoundToAttempt, publishResult(gpa, setup.attempt_dir, unrelated));
    unrelated = classified.result;
    unrelated.attempt.attempt_no = 9;
    unrelated.supersedes_result = 0;
    unrelated.correction_reason = .{ .defect = "test defect", .correction = "test correction" };
    try t.expectError(error.ResultNotBoundToAttempt, publishResult(gpa, setup.attempt_dir, unrelated));
}

test "linux: post-classification manifest or raw mutation makes the complete result chain untrusted" {
    if (comptime !enabled) return error.SkipZigTest;
    const gpa = t.allocator;

    // Raw mutation.
    {
        var root = try TempRoot.init();
        defer root.deinit();
        const setup = try setupCollected(gpa, root.fd);
        defer {
            closeFd(setup.attempt_dir);
            closeFd(setup.run_dir);
            gpa.free(setup.rows);
        }
        var loaded = try load(gpa, setup.run_dir, setup.attempt_dir);
        defer loaded.deinit(gpa);
        const classified = try vm.classifyAttempt(gpa, loaded.input(null));
        defer classified.deinit(gpa);
        try publishResult(gpa, setup.attempt_dir, classified.result);
        const raw = try openDir(setup.attempt_dir, "raw", .must_exist);
        defer closeFd(raw);
        try tamper(raw, "gen0.rr", "post-classification mutation\n");
        try t.expectError(error.ResultChainUntrusted, readAttempt(gpa, setup.attempt_dir));
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        try t.expectError(error.ResultChainUntrusted, priorState(arena.allocator(), setup.run_dir, setup.rows[0].row_id, 1));
    }

    // Manifest mutation.
    {
        var root = try TempRoot.init();
        defer root.deinit();
        const setup = try setupCollected(gpa, root.fd);
        defer {
            closeFd(setup.attempt_dir);
            closeFd(setup.run_dir);
            gpa.free(setup.rows);
        }
        var loaded = try load(gpa, setup.run_dir, setup.attempt_dir);
        defer loaded.deinit(gpa);
        const classified = try vm.classifyAttempt(gpa, loaded.input(null));
        defer classified.deinit(gpa);
        try publishResult(gpa, setup.attempt_dir, classified.result);
        try tamper(setup.attempt_dir, "manifest.json", " \n");
        try t.expectError(error.ResultChainUntrusted, readAttempt(gpa, setup.attempt_dir));
    }

    // Run cohort mutation.
    {
        var root = try TempRoot.init();
        defer root.deinit();
        const setup = try setupCollected(gpa, root.fd);
        defer {
            closeFd(setup.attempt_dir);
            closeFd(setup.run_dir);
            gpa.free(setup.rows);
        }
        var loaded = try load(gpa, setup.run_dir, setup.attempt_dir);
        defer loaded.deinit(gpa);
        const classified = try vm.classifyAttempt(gpa, loaded.input(null));
        defer classified.deinit(gpa);
        try publishResult(gpa, setup.attempt_dir, classified.result);
        try tamper(setup.run_dir, "run.json", " \n");
        try t.expectError(error.ResultChainUntrusted, readAttempt(gpa, setup.attempt_dir));
    }
}

test "linux: latest contiguous trusted result controls priorState; gaps and malformed links never fall back" {
    if (comptime !enabled) return error.SkipZigTest;
    const gpa = t.allocator;

    // result.1 changes the authoritative classification from pass to invalid.
    {
        var root = try TempRoot.init();
        defer root.deinit();
        const setup = try setupCollected(gpa, root.fd);
        defer {
            closeFd(setup.attempt_dir);
            closeFd(setup.run_dir);
            gpa.free(setup.rows);
        }
        var loaded = try load(gpa, setup.run_dir, setup.attempt_dir);
        defer loaded.deinit(gpa);
        const base = try vm.classifyAttempt(gpa, loaded.input(null));
        defer base.deinit(gpa);
        try publishResult(gpa, setup.attempt_dir, base.result);

        const revised_reasons = [_]vm.Reason{vm.reason(.harness_operator_abort, .{ .actual = "analyzer correction" })};
        var revised = base.result;
        revised.analyzer.version += 1;
        revised.analyzer.source_commit = try vm.CommitHex.parse("1111111111111111111111111111111111111111");
        try t.expect(!revised.analyzer.source_commit.eql(base.result.analyzer.source_commit));
        revised.correction_reason = .{ .defect = "prior analyzer omitted the harness outcome", .correction = "include the recorded harness outcome" };
        revised.reasons = &revised_reasons;
        revised.classification = .invalid;
        revised.supersedes_result = 0;
        try publishResult(gpa, setup.attempt_dir, revised);

        var files = try readAttempt(gpa, setup.attempt_dir);
        defer files.deinit(gpa);
        try t.expectEqual(@as(?u32, 1), files.result_index);
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        const latest = try vm.parseResultLeaky(arena.allocator(), files.result.?);
        try t.expectEqual(vm.Classification.invalid, latest.classification);
        const prior = try priorState(arena.allocator(), setup.run_dir, setup.rows[0].row_id, 1);
        try t.expectEqual(vm.Classification.invalid, prior.classified.classification);
        try t.expectEqual(vm.ReasonCode.harness_operator_abort, prior.classified.reason_codes[0]);
    }

    // A numbered result without its predecessor is a gap, not a base-result fallback.
    {
        var root = try TempRoot.init();
        defer root.deinit();
        const setup = try setupCollected(gpa, root.fd);
        defer {
            closeFd(setup.attempt_dir);
            closeFd(setup.run_dir);
            gpa.free(setup.rows);
        }
        var loaded = try load(gpa, setup.run_dir, setup.attempt_dir);
        defer loaded.deinit(gpa);
        const base = try vm.classifyAttempt(gpa, loaded.input(null));
        defer base.deinit(gpa);
        try publishResult(gpa, setup.attempt_dir, base.result);
        var result2 = base.result;
        result2.supersedes_result = 1;
        const bytes = try serialize(gpa, result2);
        defer gpa.free(bytes);
        try atomicPublish(setup.attempt_dir, "result.2.json", bytes);
        try t.expectError(error.ResultChainUntrusted, readAttempt(gpa, setup.attempt_dir));
    }

    // A malformed intermediate link is equally untrusted.
    {
        var root = try TempRoot.init();
        defer root.deinit();
        const setup = try setupCollected(gpa, root.fd);
        defer {
            closeFd(setup.attempt_dir);
            closeFd(setup.run_dir);
            gpa.free(setup.rows);
        }
        var loaded = try load(gpa, setup.run_dir, setup.attempt_dir);
        defer loaded.deinit(gpa);
        const base = try vm.classifyAttempt(gpa, loaded.input(null));
        defer base.deinit(gpa);
        try publishResult(gpa, setup.attempt_dir, base.result);
        try atomicPublish(setup.attempt_dir, "result.1.json", "not json\n");
        try t.expectError(error.ResultChainUntrusted, readAttempt(gpa, setup.attempt_dir));
    }

    // A well-formed link naming another attempt is foreign and untrusted.
    {
        var root = try TempRoot.init();
        defer root.deinit();
        const setup = try setupCollected(gpa, root.fd);
        defer {
            closeFd(setup.attempt_dir);
            closeFd(setup.run_dir);
            gpa.free(setup.rows);
        }
        var loaded = try load(gpa, setup.run_dir, setup.attempt_dir);
        defer loaded.deinit(gpa);
        const base = try vm.classifyAttempt(gpa, loaded.input(null));
        defer base.deinit(gpa);
        try publishResult(gpa, setup.attempt_dir, base.result);
        var foreign = base.result;
        foreign.attempt.attempt_no = 99;
        foreign.supersedes_result = 0;
        foreign.analyzer.version += 1;
        foreign.correction_reason = .{ .defect = "test defect", .correction = "test correction" };
        const bytes = try serialize(gpa, foreign);
        defer gpa.free(bytes);
        try atomicPublish(setup.attempt_dir, "result.1.json", bytes);
        try t.expectError(error.ResultChainUntrusted, readAttempt(gpa, setup.attempt_dir));
    }
}

test "linux: publisher and direct disk links enforce identical re-derivation invariants" {
    if (comptime !enabled) return error.SkipZigTest;
    const gpa = t.allocator;
    const Defect = enum { equal_version, decreasing_version, missing_reason, empty_reason, wrong_predecessor, foreign_analyzer, bad_hash };
    inline for (std.meta.tags(Defect)) |defect| {
        var root = try TempRoot.init();
        defer root.deinit();
        const setup = try setupCollected(gpa, root.fd);
        defer {
            closeFd(setup.attempt_dir);
            closeFd(setup.run_dir);
            gpa.free(setup.rows);
        }
        var loaded = try load(gpa, setup.run_dir, setup.attempt_dir);
        defer loaded.deinit(gpa);
        const classified = try vm.classifyAttempt(gpa, loaded.input(null));
        defer classified.deinit(gpa);
        var base = classified.result;
        base.analyzer.version = 2;
        try publishResult(gpa, setup.attempt_dir, base);
        var bad = base;
        bad.supersedes_result = 0;
        bad.analyzer.version = 3;
        bad.correction_reason = .{ .defect = "omitted observation", .correction = "retain observation" };
        const expected_error = switch (defect) {
            .equal_version => blk: {
                bad.analyzer.version = 2;
                break :blk error.AnalyzerVersionNotIncreased;
            },
            .decreasing_version => blk: {
                bad.analyzer.version = 1;
                break :blk error.AnalyzerVersionNotIncreased;
            },
            .missing_reason => blk: {
                bad.correction_reason = null;
                break :blk error.MissingCorrectionReason;
            },
            .empty_reason => blk: {
                bad.correction_reason.?.correction = " \t\n";
                break :blk error.MissingCorrectionReason;
            },
            .wrong_predecessor => blk: {
                bad.supersedes_result = 4;
                break :blk error.ResultSupersessionNotAdjacent;
            },
            .foreign_analyzer => blk: {
                bad.analyzer.name = "foreign";
                break :blk error.UnknownAnalyzer;
            },
            .bad_hash => blk: {
                bad.inputs.run_sha256 = vm.sha256Hex("foreign run");
                break :blk error.ResultNotBoundToAttempt;
            },
        };
        try t.expectError(expected_error, publishResult(gpa, setup.attempt_dir, bad));
        // Bypass publication completely: the trusted reader must still reject it.
        const bytes = try serialize(gpa, bad);
        defer gpa.free(bytes);
        try atomicPublish(setup.attempt_dir, "result.1.json", bytes);
        try t.expectError(error.ResultChainUntrusted, resolveResults(gpa, setup.attempt_dir));
        try t.expectError(error.ResultChainUntrusted, readAttempt(gpa, setup.attempt_dir));
    }
}

test "linux: causally classified aborts permit structured same-run repair, unclassified and valid attempts do not" {
    if (comptime !enabled) return error.SkipZigTest;
    const gpa = t.allocator;
    var root = try TempRoot.init();
    defer root.deinit();

    var slugs: [256]u8 = undefined;
    const specs = [_]vm.RowSpec{fx.spec(.zc4, 0)};
    const rows = try vm.declareRows(gpa, &specs, &slugs);
    defer gpa.free(rows);
    const run = fx.run(rows);
    const run_dir = try createRun(gpa, root.fd, run);
    defer closeFd(run_dir);
    const m1 = fx.manifest(rows[0]);
    const a1 = try declareAttempt(gpa, run_dir, run, m1);
    defer closeFd(a1);
    try appendMilestone(gpa, a1, fx.milestone(m1.attempt, .declared, 0, null));
    // Partial producer output is retained diagnostically but was never
    // collected as evidence; it must not make the causal abort unclassifiable.
    try appendRaw(gpa, a1, "partial.log", "partial output before abort\n");
    var abort = fx.aborted(m1.attempt, 1, .arming_probe_unavailable, .{ .path = "/proc/self/status", .field = "VmLck" });
    abort.detail = "required environment probe unavailable";
    try appendMilestone(gpa, a1, abort);

    // Aborted is only a lifecycle fact; until its causal result is committed,
    // a retry is refused as unclassified.
    const causes = [_]vm.ReasonCode{.arming_probe_unavailable};
    var m2 = m1;
    m2.attempt.attempt_no = 2;
    m2.supersession = fx.supersession(1, .unestablished, true, &causes);
    try t.expectError(error.PriorAttemptUnclassified, declareAttempt(gpa, run_dir, run, m2));

    var loaded = try load(gpa, run_dir, a1);
    defer loaded.deinit(gpa);
    const result = try vm.classifyAttempt(gpa, loaded.input(null));
    defer result.deinit(gpa);
    try t.expectEqual(vm.Classification.unestablished, result.result.classification);
    try t.expectEqual(vm.ReasonCode.arming_probe_unavailable, result.result.reasons[0].code);
    try t.expectEqual(vm.ReasonCode.note_attempt_aborted, result.result.reasons[1].code);
    try publishResult(gpa, a1, result.result);

    // The structured supersession cites the actual causal code and correction.
    const a2 = try declareAttempt(gpa, run_dir, run, m2);
    defer closeFd(a2);
    try t.expect(exists(a2, "manifest.json"));

    // A generic or unrecorded cause is refused.
    var m3 = m2;
    m3.attempt.attempt_no = 3;
    const wrong = [_]vm.ReasonCode{.harness_affinity_failed};
    m3.supersession = fx.supersession(2, .invalid, false, &wrong);
    try t.expectError(error.PriorAttemptUnclassified, declareAttempt(gpa, run_dir, run, m3));
}
