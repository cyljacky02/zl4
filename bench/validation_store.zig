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

fn check(rc: usize) !void {
    return switch (linux.errno(rc)) {
        .SUCCESS => {},
        .EXIST => error.AlreadyExists,
        .NOENT => error.NotFound,
        .NOTDIR => error.NotFound,
        .ACCES, .PERM => error.PermissionDenied,
        .NOSPC, .DQUOT => error.NoSpace,
        .IO => error.InputOutput,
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
    return fdOf(linux.openat(parent, name.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0));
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

/// Write-once atomic publication. The temporary name is `<name>.tmp`; a
/// crash leaves only that file, which readers ignore. The final rename never
/// replaces an existing artifact.
pub fn atomicPublish(dir: fd_t, name: [:0]const u8, bytes: []const u8) !void {
    if (comptime !enabled) return error.UnsupportedPlatform;
    var tmp_buffer: [256]u8 = undefined;
    const tmp = try zpath(&tmp_buffer, "{s}.tmp", .{name});
    if (exists(dir, name)) return error.AlreadyExists;
    const flags: linux.O = .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true };
    var rc = linux.openat(dir, tmp.ptr, flags, 0o600);
    if (linux.errno(rc) == .EXIST) {
        // a temporary left by a crash is never evidence; replace it
        try check(linux.unlinkat(dir, tmp.ptr, 0));
        rc = linux.openat(dir, tmp.ptr, flags, 0o600);
    }
    const fd = try fdOf(rc);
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

/// Read a whole file; `null` when it does not exist.
pub fn readFile(allocator: std.mem.Allocator, dir: fd_t, name: [:0]const u8) !?[]u8 {
    if (comptime !enabled) return error.UnsupportedPlatform;
    const rc = linux.openat(dir, name.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) == .NOENT) return null;
    const fd = try fdOf(rc);
    defer closeFd(fd);
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(allocator);
    var chunk: [65536]u8 = undefined;
    while (true) {
        const n = linux.read(fd, &chunk, chunk.len);
        try check(n);
        if (n == 0) break;
        if (list.items.len + n > MAX_FILE) return error.FileTooLarge;
        try list.appendSlice(allocator, chunk[0..n]);
    }
    return try list.toOwnedSlice(allocator);
}

// ---------------------------------------------------------------------------
// run and attempt directories
// ---------------------------------------------------------------------------

/// Create `<root>/<run_id>/` exclusively and publish `run.json`.
pub fn createRun(root: fd_t, run: vm.Run, run_json: []const u8) !fd_t {
    if (comptime !enabled) return error.UnsupportedPlatform;
    try vm.verifyRun(run);
    var name: [256]u8 = undefined;
    const dir = try openDir(root, try zpath(&name, "{s}", .{run.run_id.slice()}), .must_create);
    errdefer closeFd(dir);
    try atomicPublish(dir, "run.json", run_json);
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

/// What the store knows about a prior attempt, from its files alone.
pub fn priorState(allocator: std.mem.Allocator, run_dir: fd_t, row_id: vm.RowId, attempt_no: u32) !vm.PriorAttemptState {
    if (comptime !enabled) return error.UnsupportedPlatform;
    const dir = openAttemptDir(run_dir, row_id, attempt_no, .must_exist) catch |err| switch (err) {
        error.NotFound => return .none,
        else => return err,
    };
    defer closeFd(dir);
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    if (try readFile(arena.allocator(), dir, "result.json")) |bytes| {
        const result = try vm.parseResultLeaky(arena.allocator(), bytes);
        return .{ .classified = result.classification };
    }
    if (try readFile(arena.allocator(), dir, "milestones.jsonl")) |bytes| {
        const milestones = try vm.parseMilestonesLeaky(arena.allocator(), bytes);
        if (vm.milestonesTerminal(milestones) == .aborted) return .aborted;
    }
    return .unclassified;
}

/// Declare attempt `manifest.attempt.attempt_no` for its row: enforces the
/// same-run supersession rule against the prior attempt's recorded state,
/// creates the attempt directory exclusively and publishes `manifest.json`
/// once. Returns the attempt directory.
pub fn declareAttempt(allocator: std.mem.Allocator, run_dir: fd_t, run: vm.Run, manifest: vm.Manifest, manifest_json: []const u8) !fd_t {
    if (comptime !enabled) return error.UnsupportedPlatform;
    try vm.verifyManifest(manifest, run);
    const n = manifest.attempt.attempt_no;
    const prior: vm.PriorAttemptState = if (n == 1) .none else try priorState(allocator, run_dir, manifest.attempt.row_id, n - 1);
    try vm.checkDeclaration(n, prior, manifest.supersession_reason);
    const dir = try openAttemptDir(run_dir, manifest.attempt.row_id, n, .must_create);
    errdefer closeFd(dir);
    const raw = try openDir(dir, "raw", .must_create);
    closeFd(raw);
    try atomicPublish(dir, "manifest.json", manifest_json);
    return dir;
}

pub fn openAttempt(run_dir: fd_t, row_id: vm.RowId, attempt_no: u32) !fd_t {
    if (comptime !enabled) return error.UnsupportedPlatform;
    return openAttemptDir(run_dir, row_id, attempt_no, .must_exist);
}

/// `arming.json` is published once, atomically, and never rewritten.
pub fn publishArming(attempt_dir: fd_t, arming_json: []const u8) !void {
    if (comptime !enabled) return error.UnsupportedPlatform;
    try atomicPublish(attempt_dir, "arming.json", arming_json);
}

fn loadMilestones(arena: std.mem.Allocator, attempt_dir: fd_t) ![]vm.Milestone {
    const bytes = (try readFile(arena, attempt_dir, "milestones.jsonl")) orelse return &.{};
    return vm.parseMilestonesLeaky(arena, bytes);
}

/// Append one milestone. The sequence number must equal the count already
/// recorded, no milestone may follow `collected`/`aborted`, and nothing may
/// be appended once a result exists.
pub fn appendMilestone(allocator: std.mem.Allocator, attempt_dir: fd_t, milestone: vm.Milestone) !void {
    if (comptime !enabled) return error.UnsupportedPlatform;
    if (exists(attempt_dir, "result.json")) return error.AlreadyClassified;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const existing = try loadMilestones(arena.allocator(), attempt_dir);
    if (vm.milestonesTerminal(existing) != null) return error.LifecycleTerminal;
    if (milestone.seq != existing.len) return error.MilestoneSequence;
    var candidate = try arena.allocator().alloc(vm.Milestone, existing.len + 1);
    @memcpy(candidate[0..existing.len], existing);
    candidate[existing.len] = milestone;
    try vm.verifyMilestones(milestone.attempt, candidate);
    var buffer: [65536]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    vm.writeJson(milestone, &writer) catch return error.MilestoneTooLarge;
    const fd = try fdOf(linux.openat(attempt_dir, "milestones.jsonl", .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true, .CLOEXEC = true }, 0o600));
    defer closeFd(fd);
    try writeAll(fd, writer.buffered());
    try check(linux.fsync(fd));
    if (existing.len == 0) try check(linux.fsync(attempt_dir));
}

/// A live producer may create and append its own raw output until the
/// attempt is collected; afterwards the raw set is frozen.
pub fn openRawForAppend(allocator: std.mem.Allocator, attempt_dir: fd_t, name: [:0]const u8) !fd_t {
    if (comptime !enabled) return error.UnsupportedPlatform;
    if (std.mem.indexOfScalar(u8, name, '/') != null or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.InvalidRawName;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    if (vm.milestonesTerminal(try loadMilestones(arena.allocator(), attempt_dir)) != null) return error.RawFrozen;
    const raw = try openDir(attempt_dir, "raw", .must_exist);
    defer closeFd(raw);
    return fdOf(linux.openat(raw, name.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true, .CLOEXEC = true }, 0o600));
}

pub const RawFile = struct { name: []const u8, bytes: u64, sha256: vm.Sha256Hex };

/// Fsync every raw file and hash it. The caller turns these into
/// `ArtifactRef`s (adding producer, clock domain and evidence key) for the
/// `collected` milestone; from then on any divergence is invalid evidence.
pub fn collectRaw(allocator: std.mem.Allocator, attempt_dir: fd_t) ![]RawFile {
    if (comptime !enabled) return error.UnsupportedPlatform;
    const raw = try openDir(attempt_dir, "raw", .must_exist);
    defer closeFd(raw);
    var list: std.ArrayList(RawFile) = .empty;
    errdefer {
        for (list.items) |f| allocator.free(f.name);
        list.deinit(allocator);
    }
    var buffer: [16384]u8 align(8) = undefined;
    while (true) {
        const n = linux.getdents64(raw, &buffer, buffer.len);
        try check(n);
        if (n == 0) break;
        var offset: usize = 0;
        while (offset < n) {
            const entry: *align(1) const linux.dirent64 = @ptrCast(&buffer[offset]);
            const name_ptr: [*:0]const u8 = @ptrCast(&buffer[offset + @offsetOf(linux.dirent64, "name")]);
            const name = std.mem.span(name_ptr);
            offset += entry.reclen;
            if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            if (entry.type != linux.DT.REG) return error.RawNotRegularFile;
            var zname: [256]u8 = undefined;
            const z = try zpath(&zname, "{s}", .{name});
            const fd = try fdOf(linux.openat(raw, z.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0));
            defer closeFd(fd);
            try check(linux.fsync(fd));
            const content = (try readFile(allocator, raw, z)) orelse return error.NotFound;
            defer allocator.free(content);
            try list.append(allocator, .{ .name = try allocator.dupe(u8, name), .bytes = content.len, .sha256 = vm.sha256Hex(content) });
        }
    }
    try check(linux.fsync(raw));
    return list.toOwnedSlice(allocator);
}

pub fn freeRaw(allocator: std.mem.Allocator, files: []RawFile) void {
    for (files) |f| allocator.free(f.name);
    allocator.free(files);
}

pub fn resultName(buffer: *[256]u8, k: u32) ![:0]const u8 {
    return if (k == 0) zpath(buffer, "result.json", .{}) else zpath(buffer, "result.{d}.json", .{k});
}

/// Publish the classification commit marker. `k == 0` is `result.json`;
/// `k > 0` is a numbered re-derivation that must name `result.<k-1>.json` (or
/// `result.json`) as its predecessor and must exist before it is published.
pub fn publishResult(allocator: std.mem.Allocator, attempt_dir: fd_t, result: vm.Result, result_json: []const u8, k: u32) !void {
    if (comptime !enabled) return error.UnsupportedPlatform;
    try vm.verifyResult(result);
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    if (vm.milestonesTerminal(try loadMilestones(arena.allocator(), attempt_dir)) == null) return error.AttemptNotTerminal;
    var name: [256]u8 = undefined;
    if (k == 0) {
        if (result.supersedes_result != null) return error.SupersessionOnFirstResult;
    } else {
        if (result.supersedes_result != k - 1) return error.ResultSupersessionNotAdjacent;
        var prior: [256]u8 = undefined;
        if (!exists(attempt_dir, try resultName(&prior, k - 1))) return error.PriorResultMissing;
    }
    try atomicPublish(attempt_dir, try resultName(&name, k), result_json);
}

// ---------------------------------------------------------------------------
// reader
// ---------------------------------------------------------------------------

pub const AttemptFiles = struct {
    manifest: ?[]u8,
    arming: ?[]u8,
    milestones: ?[]u8,
    result: ?[]u8,
    /// A crash left a temporary file behind; it is not evidence.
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

/// Read the attempt's authoritative files. Temporary files are never read.
pub fn readAttempt(allocator: std.mem.Allocator, attempt_dir: fd_t) !AttemptFiles {
    if (comptime !enabled) return error.UnsupportedPlatform;
    var files: AttemptFiles = .{ .manifest = null, .arming = null, .milestones = null, .result = null, .pending_tmp = false };
    errdefer files.deinit(allocator);
    files.manifest = try readFile(allocator, attempt_dir, "manifest.json");
    files.arming = try readFile(allocator, attempt_dir, "arming.json");
    files.milestones = try readFile(allocator, attempt_dir, "milestones.jsonl");
    files.result = try readFile(allocator, attempt_dir, "result.json");
    for ([_][:0]const u8{ "manifest.json.tmp", "arming.json.tmp", "result.json.tmp" }) |tmp| files.pending_tmp = files.pending_tmp or exists(attempt_dir, tmp);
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
        _ = linux.lseek(dir, 0, 0);
    }
}

const TempRoot = struct {
    path: [256]u8,
    len: usize,
    fd: fd_t,
    fn init() !TempRoot {
        var ts: linux.timespec = undefined;
        _ = linux.clock_gettime(.MONOTONIC, &ts);
        var root: TempRoot = undefined;
        const path = try std.fmt.bufPrintZ(&root.path, "/tmp/zl4-validation-store-{d}-{d}", .{ linux.getpid(), @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec)) });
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

fn json(buffer: []u8, value: anytype) ![]const u8 {
    var writer = std.Io.Writer.fixed(buffer);
    try vm.writeJson(value, &writer);
    return writer.buffered();
}

test "linux: full attempt lifecycle is create-only, append-only, and classified only by result.json" {
    if (comptime !enabled) return error.SkipZigTest;
    var root = try TempRoot.init();
    defer root.deinit();
    const gpa = t.allocator;

    var slugs: [256]u8 = undefined;
    const specs = [_]vm.RowSpec{ fx.spec(.zc4, 0), fx.spec(.zc8, 0) };
    const rows = try vm.declareRows(gpa, &specs, &slugs);
    defer gpa.free(rows);
    const run = fx.run(rows);
    var run_buffer: [65536]u8 = undefined;
    const run_json = try json(&run_buffer, run);
    const run_dir = try createRun(root.fd, run, run_json);
    defer closeFd(run_dir);
    try t.expectError(error.AlreadyExists, createRun(root.fd, run, run_json));
    try t.expectError(error.AlreadyExists, atomicPublish(run_dir, "run.json", "{}\n"));

    // declare attempt 1 of row 0; manifest is write-once
    const manifest = fx.manifest(rows[0]);
    var manifest_buffer: [65536]u8 = undefined;
    const manifest_json = try json(&manifest_buffer, manifest);
    const attempt = try declareAttempt(gpa, run_dir, run, manifest, manifest_json);
    defer closeFd(attempt);
    try t.expectError(error.AlreadyExists, declareAttempt(gpa, run_dir, run, manifest, manifest_json));
    try t.expectError(error.AlreadyExists, atomicPublish(attempt, "manifest.json", "{}\n"));
    try t.expectEqual(vm.PriorAttemptState.unclassified, try priorState(gpa, run_dir, rows[0].row_id, 1));
    try t.expectEqual(vm.PriorAttemptState.none, try priorState(gpa, run_dir, rows[1].row_id, 1));

    // attempt 2 cannot be declared over an unclassified attempt 1
    var m2 = manifest;
    m2.attempt.attempt_no = 2;
    m2.supersedes_attempt_no = 1;
    m2.supersession_reason = .supersession_prior_not_valid;
    var m2_buffer: [65536]u8 = undefined;
    const m2_json = try json(&m2_buffer, m2);
    try t.expectError(error.PriorAttemptUnclassified, declareAttempt(gpa, run_dir, run, m2, m2_json));

    // milestones: declared, then arming published once, then armed/started
    try appendMilestone(gpa, attempt, fx.milestone(manifest.attempt, .declared, 0, null));
    try t.expectError(error.MilestoneSequence, appendMilestone(gpa, attempt, fx.milestone(manifest.attempt, .armed, 0, null)));
    try t.expectError(error.MilestoneSequence, appendMilestone(gpa, attempt, fx.milestone(manifest.attempt, .started, 1, null)));
    const bins = fx.binaries(4);
    const arming = fx.arming(manifest, &bins);
    var arming_buffer: [65536]u8 = undefined;
    const arming_json = try json(&arming_buffer, arming);
    try publishArming(attempt, arming_json);
    try t.expectError(error.AlreadyExists, publishArming(attempt, arming_json));
    try appendMilestone(gpa, attempt, fx.milestone(manifest.attempt, .armed, 1, null));
    try appendMilestone(gpa, attempt, fx.milestone(manifest.attempt, .started, 2, null));

    // a live producer appends its raw output while running
    const content = fx.a8Text("0");
    const split = std.mem.indexOfScalar(u8, content, '\n').? + 1;
    {
        const raw_fd = try openRawForAppend(gpa, attempt, "gen0.rr");
        defer closeFd(raw_fd);
        try writeAll(raw_fd, content[0..split]);
    }
    {
        const raw_fd = try openRawForAppend(gpa, attempt, "gen0.rr");
        defer closeFd(raw_fd);
        try writeAll(raw_fd, content[split..]);
    }
    try t.expectError(error.InvalidRawName, openRawForAppend(gpa, attempt, "../escape"));
    try appendMilestone(gpa, attempt, fx.milestone(manifest.attempt, .stopped, 3, null));

    // collect: hash the frozen raw set and record it on the terminal milestone
    const raw_files = try collectRaw(gpa, attempt);
    defer freeRaw(gpa, raw_files);
    try t.expectEqual(@as(usize, 1), raw_files.len);
    try t.expectEqualStrings("gen0.rr", raw_files[0].name);
    try t.expect(raw_files[0].sha256.eql(vm.sha256Hex(content)));
    const refs = [_]vm.ArtifactRef{.{ .path = "raw/gen0.rr", .bytes = raw_files[0].bytes, .sha256 = raw_files[0].sha256, .producer_actor_id = "gen0", .clock_domain = .monotonic, .evidence_key = .a8_payload_verification }};
    try appendMilestone(gpa, attempt, fx.milestone(manifest.attempt, .collected, 4, &refs));
    try t.expectError(error.LifecycleTerminal, appendMilestone(gpa, attempt, fx.milestone(manifest.attempt, .collected, 5, &refs)));
    try t.expectError(error.RawFrozen, openRawForAppend(gpa, attempt, "gen0.rr"));

    // unclassified until result.json exists; a stray .tmp is reported and ignored
    var files = try readAttempt(gpa, attempt);
    try t.expect(!files.classified());
    try t.expect(!files.pending_tmp);
    try t.expectEqualStrings(manifest_json, files.manifest.?);
    try t.expectEqualStrings(arming_json, files.arming.?);
    files.deinit(gpa);
    {
        const stray = try fdOf(linux.openat(attempt, "result.json.tmp", .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600));
        closeFd(stray);
    }
    files = try readAttempt(gpa, attempt);
    try t.expect(!files.classified());
    try t.expect(files.pending_tmp);
    files.deinit(gpa);
    try t.expectEqual(vm.PriorAttemptState.unclassified, try priorState(gpa, run_dir, rows[0].row_id, 1));
    _ = linux.unlinkat(attempt, "result.json.tmp", 0);

    // classify from the stored bytes and publish the commit marker
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    files = try readAttempt(gpa, attempt);
    defer files.deinit(gpa);
    const stored_run = try vm.parseRunLeaky(arena.allocator(), run_json);
    const stored_manifest = try vm.parseManifestLeaky(arena.allocator(), files.manifest.?, stored_run);
    const stored_arming = try vm.parseArmingLeaky(arena.allocator(), files.arming.?);
    const stored_milestones = try vm.parseMilestonesLeaky(arena.allocator(), files.milestones.?);
    const raw_dir = try openDir(attempt, "raw", .must_exist);
    defer closeFd(raw_dir);
    const raw_content = (try readFile(gpa, raw_dir, "gen0.rr")).?;
    defer gpa.free(raw_content);
    const artifacts = [_]vm.ArtifactInput{.{ .ref = refs[0], .content = raw_content, .boot_id = fx.boot_id }};
    const classified = try vm.classifyAttempt(gpa, .{
        .run = stored_run,
        .manifest = stored_manifest,
        .manifest_bytes = files.manifest.?,
        .arming = stored_arming,
        .arming_bytes = files.arming.?,
        .milestones = stored_milestones,
        .milestones_bytes = files.milestones.?,
        .artifacts = &artifacts,
        .classified = .{ .realtime_ns = 1, .monotonic_ns = 2_000, .boottime_ns = 3 },
        .analyzer_source_commit = fx.commit,
    });
    defer classified.deinit(gpa);
    try t.expectEqual(vm.Classification.pass, classified.result.classification);
    var result_buffer: [65536]u8 = undefined;
    const result_json = try json(&result_buffer, classified.result);
    try t.expectError(error.ResultSupersessionNotAdjacent, publishResult(gpa, attempt, classified.result, result_json, 1));
    try publishResult(gpa, attempt, classified.result, result_json, 0);
    try t.expectError(error.AlreadyExists, publishResult(gpa, attempt, classified.result, result_json, 0));
    try t.expectError(error.AlreadyClassified, appendMilestone(gpa, attempt, fx.milestone(manifest.attempt, .aborted, 5, null)));

    const after = try readAttempt(gpa, attempt);
    defer after.deinit(gpa);
    try t.expect(after.classified());
    try t.expectEqualStrings(result_json, after.result.?);
    try t.expectEqualStrings(manifest_json, after.manifest.?);
    const stored_result = try vm.parseResultLeaky(arena.allocator(), after.result.?);
    try t.expect(stored_result.inputs.manifest_sha256.eql(vm.sha256Hex(after.manifest.?)));
    try t.expect(stored_result.inputs.milestones_sha256.eql(vm.sha256Hex(after.milestones.?)));
    try t.expectEqual(vm.PriorAttemptState{ .classified = .pass }, try priorState(gpa, run_dir, rows[0].row_id, 1));

    // a valid pass is never superseded inside the run
    try t.expectError(error.ValidAttemptNotSupersedable, declareAttempt(gpa, run_dir, run, m2, m2_json));
    try t.expectError(error.NotFound, openAttempt(run_dir, rows[0].row_id, 2));

    // a newer analyzer re-derivation is a numbered, adjacent supersession
    var rederived = classified.result;
    rederived.supersedes_result = 0;
    var rederived_buffer: [65536]u8 = undefined;
    const rederived_json = try json(&rederived_buffer, rederived);
    try t.expectError(error.SupersessionOnFirstResult, publishResult(gpa, attempt, rederived, rederived_json, 0));
    try t.expectError(error.ResultSupersessionNotAdjacent, publishResult(gpa, attempt, rederived, rederived_json, 2));
    var skipped = classified.result;
    skipped.supersedes_result = 1;
    var skipped_buffer: [65536]u8 = undefined;
    const skipped_json = try json(&skipped_buffer, skipped);
    try t.expectError(error.PriorResultMissing, publishResult(gpa, attempt, skipped, skipped_json, 2));
    try publishResult(gpa, attempt, rederived, rederived_json, 1);
    try t.expect(exists(attempt, "result.1.json"));
    try t.expect(!exists(attempt, "result.2.json"));
    // a stale temporary from a crashed publication is replaced, never trusted
    {
        const stale = try fdOf(linux.openat(attempt, "note.json.tmp", .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600));
        closeFd(stale);
    }
    try atomicPublish(attempt, "note.json", "{}\n");
    try t.expect(!exists(attempt, "note.json.tmp"));
}

test "linux: aborted and invalid attempts may be retried in the same run, unfinished attempts cannot be classified" {
    if (comptime !enabled) return error.SkipZigTest;
    var root = try TempRoot.init();
    defer root.deinit();
    const gpa = t.allocator;
    var slugs: [256]u8 = undefined;
    const specs = [_]vm.RowSpec{fx.spec(.off4, 1)};
    const rows = try vm.declareRows(gpa, &specs, &slugs);
    defer gpa.free(rows);
    const run = fx.run(rows);
    var run_buffer: [65536]u8 = undefined;
    const run_dir = try createRun(root.fd, run, try json(&run_buffer, run));
    defer closeFd(run_dir);

    const m1 = fx.manifest(rows[0]);
    var b1: [65536]u8 = undefined;
    const a1 = try declareAttempt(gpa, run_dir, run, m1, try json(&b1, m1));
    defer closeFd(a1);
    try appendMilestone(gpa, a1, fx.milestone(m1.attempt, .declared, 0, null));
    // classification before a terminal milestone is refused by the store
    var dummy_buffer: [65536]u8 = undefined;
    const dummy: vm.Result = .{
        .attempt = m1.attempt,
        .analyzer = .{ .name = vm.ANALYZER_NAME, .version = vm.ANALYZER_VERSION, .source_commit = fx.commit },
        .classified_realtime_ns = 0,
        .classified_monotonic_ns = 0,
        .inputs = .{ .manifest_sha256 = vm.sha256Hex(""), .arming_sha256 = null, .milestones_sha256 = vm.sha256Hex(""), .raw_artifacts = &.{} },
        .evidence = &.{},
        .reasons = &.{vm.reason(.harness_attempt_aborted, .{})},
        .classification = .invalid,
        .supersedes_result = null,
    };
    try t.expectError(error.AttemptNotTerminal, publishResult(gpa, a1, dummy, try json(&dummy_buffer, dummy), 0));
    var abort = fx.milestone(m1.attempt, .aborted, 1, null);
    abort.detail = "preflight failed";
    try appendMilestone(gpa, a1, abort);
    try t.expectEqual(vm.PriorAttemptState.aborted, try priorState(gpa, run_dir, rows[0].row_id, 1));

    // attempt 2 over the aborted attempt is allowed and needs a reason
    var m2 = m1;
    m2.attempt.attempt_no = 2;
    m2.supersedes_attempt_no = 1;
    var b2: [65536]u8 = undefined;
    try t.expectError(error.SupersessionIncomplete, declareAttempt(gpa, run_dir, run, m2, try json(&b2, m2)));
    m2.supersession_reason = .supersession_prior_not_valid;
    const a2 = try declareAttempt(gpa, run_dir, run, m2, try json(&b2, m2));
    defer closeFd(a2);
    try appendMilestone(gpa, a2, fx.milestone(m2.attempt, .declared, 0, null));
    try appendMilestone(gpa, a2, fx.milestone(m2.attempt, .aborted, 1, null));
    // attempt 1 is untouched by the retry
    const first = try readAttempt(gpa, a1);
    defer first.deinit(gpa);
    try t.expect(std.mem.indexOf(u8, first.milestones.?, "preflight failed") != null);
    try t.expect(!first.classified());

    // attempts are never declared out of order
    var m4 = m1;
    m4.attempt.attempt_no = 4;
    m4.supersedes_attempt_no = 3;
    m4.supersession_reason = .supersession_prior_not_valid;
    var b4: [65536]u8 = undefined;
    try t.expectError(error.PriorAttemptMissing, declareAttempt(gpa, run_dir, run, m4, try json(&b4, m4)));
}
