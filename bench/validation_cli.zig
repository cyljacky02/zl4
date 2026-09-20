//! Issue 77 Step 2B A7 bridge: a thin command-line surface over
//! `validation_manifest.zig` (schemas, identity, classifier) and
//! `validation_store.zig` (durability). Every input is parsed strictly into
//! the canonical typed value before the store sees it, so a caller cannot
//! introduce a field, a verdict, an evidence state or a hash of its own: the
//! store serializes what it verified, and `classify` reads the frozen raw set
//! back from disk and runs the production classifier. There is no option to
//! mark evidence present, to choose a classification or to skip a check.
//!
//! Linux only, like the store. Every command exits 0 on success, 1 on a
//! store/schema error (the error name is on stderr), 2 on usage and 3 when a
//! run directory already exists, so an orchestrator can treat "already
//! created" separately from failure. Output on stdout is the artifact bytes
//! exactly as stored, or a small JSON acknowledgement.

const std = @import("std");
const builtin = @import("builtin");
const vm = @import("validation_manifest.zig");
const store = @import("validation_store.zig");

const linux = std.os.linux;
const enabled = builtin.os.tag == .linux;
const fd_t = store.fd_t;

/// Raw artifacts are reopened and streamed with bounded buffers; only typed
/// command input documents have the separate INPUT_LIMIT below.
const artifact_reader = @import("artifact_reader.zig");
const INPUT_LIMIT: usize = 64 << 20;

pub const usage =
    \\usage: zl4-validation <command> ...
    \\  declare-rows <row-specs.json>
    \\  create-run <root> <run.json>
    \\  declare-attempt <root> <run_id> <manifest.json>
    \\  publish-arming <root> <run_id> <row_id> <attempt_no> <arming.json>
    \\  milestone <root> <run_id> <row_id> <attempt_no> <milestone.json>
    \\  raw-import <root> <run_id> <row_id> <attempt_no> <name> <source-file>
    \\  collect-raw <root> <run_id> <row_id> <attempt_no>
    \\  classify <root> <run_id> <row_id> <attempt_no> <analyzer-source-commit>
    \\  read <root> <run_id> <row_id> <attempt_no>
    \\
;

// ---------------------------------------------------------------------------
// small Linux helpers
// ---------------------------------------------------------------------------

fn writeFd(fd: fd_t, bytes: []const u8) !void {
    var done: usize = 0;
    while (done < bytes.len) {
        const rc = linux.write(fd, bytes[done..].ptr, bytes.len - done);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.OutputFailed,
        }
        if (rc == 0) return error.OutputFailed;
        done += rc;
    }
}

/// Read one regular file under `dir` up to `limit` bytes; `null` if absent.
fn readBounded(allocator: std.mem.Allocator, dir: fd_t, name: [:0]const u8, limit: usize) !?[]u8 {
    if (comptime !enabled) return error.UnsupportedPlatform;
    const rc = linux.openat(dir, name.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true, .NONBLOCK = true }, 0);
    if (linux.errno(rc) == .NOENT) return null;
    if (linux.errno(rc) != .SUCCESS) return error.RawOpenFailed;
    const fd: fd_t = @intCast(rc);
    defer store.closeFd(fd);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var chunk: [65536]u8 = undefined;
    while (true) {
        const n = linux.read(fd, &chunk, chunk.len);
        switch (linux.errno(n)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.RawReadFailed,
        }
        if (n == 0) break;
        if (out.items.len + n > limit) return error.RawArtifactTooLarge;
        try out.appendSlice(allocator, chunk[0..n]);
    }
    return try out.toOwnedSlice(allocator);
}

fn anchorNow() vm.ClockAnchor {
    var anchor: vm.ClockAnchor = .{ .realtime_ns = 0, .monotonic_ns = 0, .boottime_ns = 0 };
    if (comptime !enabled) return anchor;
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.REALTIME, &ts);
    anchor.realtime_ns = @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    anchor.monotonic_ns = @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
    _ = linux.clock_gettime(.BOOTTIME, &ts);
    anchor.boottime_ns = @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
    return anchor;
}

fn zname(buffer: *[256]u8, text: []const u8) ![:0]const u8 {
    return std.fmt.bufPrintZ(buffer, "{s}", .{text}) catch error.NameTooLong;
}

/// A raw artifact name accepted by `raw-import`: one path component, not a
/// dot entry, not a store temporary.
pub const validRawName = store.validRawName;

test "boot probe is bounded and never stamps identity onto a generated multi-GiB binary" {
    const Generated = struct {
        remaining: u64 = (1 << 32) + 7,
        read_bytes: u64 = 0,
        closed: bool = false,
        fn open(ctx: *anyopaque) anyerror!artifact_reader.Reader {
            return .{ .external = .{ .ctx = ctx, .readFn = read, .closeFn = close } };
        }
        fn read(ctx: *anyopaque, buffer: []u8) anyerror!usize {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (buffer.len > 65536) return error.UnboundedRead;
            const n: usize = @intCast(@min(self.remaining, buffer.len));
            @memset(buffer[0..n], 0);
            self.remaining -= n;
            self.read_bytes += n;
            return n;
        }
        fn close(ctx: *anyopaque) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.closed = true;
        }
    };
    var generated: Generated = .{};
    var artifact = vm.fixtures.processArtifact(vm.fixtures.process_json);
    artifact.content = &.{};
    artifact.source = .{ .ctx = &generated, .openFn = Generated.open };
    try std.testing.expect((try artifactBootIdSource(std.testing.allocator, artifact)) == null);
    try std.testing.expect(generated.closed and generated.read_bytes == 65536);
}

test "source boot identity outlives probe storage and subsequent probes" {
    var storage: [4096]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&storage);
    var artifact = vm.fixtures.processArtifact("{\"boot_id\":\"first-boot\"}\n");
    const first = (try artifactBootIdSource(fixed.allocator(), artifact)).?;
    // Check ownership before dereferencing: a borrowed stack slice is already
    // invalid here, even if its bytes happen to survive until the next call.
    try std.testing.expect(@intFromPtr(first.ptr) >= @intFromPtr(&storage));
    try std.testing.expect(@intFromPtr(first.ptr) + first.len <= @intFromPtr(&storage) + storage.len);
    artifact.content = "{\"boot_id\":\"other-boot\"}\n";
    const second = (try artifactBootIdSource(fixed.allocator(), artifact)).?;
    try std.testing.expectEqualStrings("first-boot", first);
    try std.testing.expectEqualStrings("other-boot", second);
}

/// Probe only a bounded first line. Opaque bytes never acquire an arming boot ID.
pub fn artifactBootIdSource(allocator: std.mem.Allocator, artifact: vm.ArtifactInput) !?[]const u8 {
    var reader = try artifact.open();
    defer reader.close() catch {};
    var buffer: [65536]u8 = undefined;
    var used: usize = 0;
    var done = false;
    while (used < buffer.len and !done) {
        const n = try reader.read(buffer[used..]);
        if (n == 0) break;
        if (std.mem.indexOfScalar(u8, buffer[used..][0..n], '\n')) |end| {
            used += end;
            done = true;
        } else used += n;
    }
    try reader.close();
    // A binary archive or overlong first line has no source boot identity.
    if (!done and used == buffer.len) return null;
    return artifactBootId(allocator, buffer[0..used]);
}

/// Returns an allocator-owned identity; caller frees it (or owns the arena).
pub fn artifactBootId(allocator: std.mem.Allocator, content: []const u8) ?[]const u8 {
    const end = std.mem.indexOfScalar(u8, content, '\n') orelse content.len;
    const line = std.mem.trim(u8, content[0..end], " \t\r");
    if (line.len == 0 or line[0] != '{') return null;
    const Probe = struct { boot_id: ?[]const u8 = null };
    const parsed = std.json.parseFromSlice(Probe, allocator, line, .{ .ignore_unknown_fields = true }) catch return null;
    defer parsed.deinit();
    return allocator.dupe(u8, parsed.value.boot_id orelse return null) catch null;
}

// ---------------------------------------------------------------------------
// typed operations (each takes the exact canonical JSON and hands the store
// the parsed value; nothing else is accepted)
// ---------------------------------------------------------------------------

pub const Opened = struct {
    run: fd_t,
    attempt: fd_t,
    pub fn close(self: Opened) void {
        store.closeFd(self.attempt);
        store.closeFd(self.run);
    }
};

pub fn openRun(root: fd_t, run_id_text: []const u8) !fd_t {
    const run_id = vm.RunIdHex.parse(run_id_text) catch return error.InvalidRunId;
    var name: [256]u8 = undefined;
    return store.openDir(root, try zname(&name, run_id.slice()), .must_exist);
}

pub fn openAttempt(root: fd_t, run_id_text: []const u8, row_id_text: []const u8, attempt_text: []const u8) !Opened {
    const row_id = vm.RowId.parse(row_id_text) catch return error.InvalidRowId;
    const attempt_no = std.fmt.parseInt(u32, attempt_text, 10) catch return error.InvalidAttemptNumber;
    if (attempt_no == 0) return error.InvalidAttemptNumber;
    const run = try openRun(root, run_id_text);
    errdefer store.closeFd(run);
    const attempt = try store.openAttempt(run, row_id, attempt_no);
    return .{ .run = run, .attempt = attempt };
}

/// `[]RowSpec` in, `[]RowEntry` out: every digest and identity is computed here.
pub fn declareRowsJson(allocator: std.mem.Allocator, specs_json: []const u8) ![]u8 {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const specs = std.json.parseFromSliceLeaky([]vm.RowSpec, arena.allocator(), specs_json, .{}) catch return error.MalformedArtifact;
    if (specs.len == 0) return error.NoRows;
    const slugs = try arena.allocator().alloc(u8, 256 * specs.len);
    const rows = try vm.declareRows(arena.allocator(), specs, slugs);
    return store.serialize(allocator, rows);
}

pub fn createRun(allocator: std.mem.Allocator, root: fd_t, run_json: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const run = try vm.parseRunLeaky(arena.allocator(), run_json);
    const dir = try store.createRun(allocator, root, run);
    store.closeFd(dir);
}

pub fn declareAttempt(allocator: std.mem.Allocator, root: fd_t, run_id_text: []const u8, manifest_json: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const run_dir = try openRun(root, run_id_text);
    defer store.closeFd(run_dir);
    const run_bytes = (try store.readFile(arena.allocator(), run_dir, "run.json")) orelse return error.NotFound;
    const run = try vm.parseRunLeaky(arena.allocator(), run_bytes);
    const manifest = try vm.parseStrictLeaky(vm.Manifest, arena.allocator(), manifest_json, vm.SCHEMA_MANIFEST);
    const dir = try store.declareAttempt(allocator, run_dir, run, manifest);
    store.closeFd(dir);
}

pub fn publishArming(allocator: std.mem.Allocator, attempt_dir: fd_t, arming_json: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const arming = try vm.parseArmingLeaky(arena.allocator(), arming_json);
    try store.publishArming(allocator, attempt_dir, arming);
}

pub fn appendMilestone(allocator: std.mem.Allocator, attempt_dir: fd_t, milestone_json: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const milestone = try vm.parseStrictLeaky(vm.Milestone, arena.allocator(), milestone_json, vm.SCHEMA_MILESTONE);
    try store.appendMilestone(allocator, attempt_dir, milestone);
}

const Copy = struct { source: fd_t, bytes: u64 = 0 };

fn copyBody(copy: *Copy, writer: *store.RawWriter) !void {
    var chunk: [65536]u8 = undefined;
    while (true) {
        const n = linux.read(copy.source, &chunk, chunk.len);
        switch (linux.errno(n)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.SourceReadFailed,
        }
        if (n == 0) return;
        try writer.write(chunk[0..n]);
        copy.bytes += n;
    }
}

/// Copy one source file into `raw/<name>` through the store's leased writer.
/// The raw file is created exclusively under the attempt lease, so a name
/// already present is refused atomically: raw artifacts are never appended
/// twice, even by two racing importers.
pub fn rawImport(allocator: std.mem.Allocator, attempt_dir: fd_t, name: [:0]const u8, source: fd_t) !u64 {
    if (comptime !enabled) return error.UnsupportedPlatform;
    if (!validRawName(name)) return error.InvalidRawName;
    var copy: Copy = .{ .source = source };
    try store.withNewRawWriter(allocator, attempt_dir, name, &copy, copyBody);
    return copy.bytes;
}

pub fn collectRawJson(allocator: std.mem.Allocator, attempt_dir: fd_t) ![]u8 {
    const files = try store.collectRaw(allocator, attempt_dir);
    defer store.freeRaw(allocator, files);
    return store.serialize(allocator, files);
}

/// Load the attempt back exactly as an analyzer does, classify it with the
/// production verifiers and publish the result. Returns the stored bytes.
pub fn classify(allocator: std.mem.Allocator, opened: Opened, commit_text: []const u8) ![]u8 {
    if (comptime !enabled) return error.UnsupportedPlatform;
    const commit = vm.CommitHex.parse(commit_text) catch return error.InvalidAnalyzerCommit;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const files = try store.readAttempt(allocator, opened.attempt);
    defer files.deinit(allocator);
    if (files.classified()) return error.AlreadyClassified;
    const run_bytes = (try store.readFile(a, opened.run, "run.json")) orelse return error.NotFound;
    const run = try vm.parseRunLeaky(a, run_bytes);
    const manifest_bytes = files.manifest orelse return error.ManifestMissing;
    const manifest = try vm.parseManifestLeaky(a, manifest_bytes, run);
    var arming: ?vm.Arming = null;
    if (files.arming) |bytes| arming = try vm.parseArmingLeaky(a, bytes);
    const milestone_bytes = files.milestones orelse return error.NoMilestones;
    const milestones = try vm.parseMilestonesLeaky(a, milestone_bytes);
    var artifacts: []vm.ArtifactInput = &.{};
    var raw_dir: ?fd_t = null;
    defer if (raw_dir) |fd| store.closeFd(fd);
    if (vm.milestonesTerminal(milestones) == .collected) {
        const refs = milestones[milestones.len - 1].raw_artifacts.?;
        const raw = try store.openDir(opened.attempt, "raw", .must_exist);
        raw_dir = raw;
        artifacts = try store.artifactInputsLeaky(a, opened.attempt, raw, refs);
        for (artifacts) |*artifact| artifact.boot_id = try artifactBootIdSource(a, artifact.*);
    }
    const classified = try vm.classifyAttempt(allocator, .{
        .run = run,
        .run_bytes = run_bytes,
        .manifest = manifest,
        .manifest_bytes = manifest_bytes,
        .arming = arming,
        .arming_bytes = files.arming,
        .milestones = milestones,
        .milestones_bytes = milestone_bytes,
        .artifacts = artifacts,
        .classified = anchorNow(),
        .analyzer_source_commit = commit,
    });
    defer classified.deinit(allocator);
    try store.publishResult(allocator, opened.attempt, classified.result);
    return store.serialize(allocator, classified.result);
}

fn trimmed(bytes: []const u8) []const u8 {
    var end = bytes.len;
    while (end > 0 and (bytes[end - 1] == ' ' or bytes[end - 1] == '\t' or bytes[end - 1] == '\r' or bytes[end - 1] == '\n')) end -= 1;
    return bytes[0..end];
}

/// The attempt's authoritative files as one JSON object. Documents are
/// embedded verbatim; the milestone log becomes an array; an unclassified
/// attempt has `result: null`.
pub fn readJson(allocator: std.mem.Allocator, attempt_dir: fd_t) ![]u8 {
    const files = try store.readAttempt(allocator, attempt_dir);
    defer files.deinit(allocator);
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    const w = &out.writer;
    try w.writeAll("{\"manifest\":");
    try w.writeAll(if (files.manifest) |b| trimmed(b) else "null");
    try w.writeAll(",\"arming\":");
    try w.writeAll(if (files.arming) |b| trimmed(b) else "null");
    try w.writeAll(",\"milestones\":[");
    if (files.milestones) |b| {
        var first = true;
        var lines = std.mem.splitScalar(u8, b, '\n');
        while (lines.next()) |line| {
            if (line.len == 0) continue;
            if (!first) try w.writeAll(",");
            first = false;
            try w.writeAll(line);
        }
    }
    try w.writeAll("],\"result\":");
    try w.writeAll(if (files.result) |b| trimmed(b) else "null");
    try w.writeAll(",\"result_index\":");
    if (files.result_index) |k| try w.print("{d}", .{k}) else try w.writeAll("null");
    try w.print(",\"pending_tmp\":{s}}}\n", .{if (files.pending_tmp) "true" else "false"});
    return out.toOwnedSlice();
}

// ---------------------------------------------------------------------------
// command line
// ---------------------------------------------------------------------------

const Command = enum { @"declare-rows", @"create-run", @"declare-attempt", @"publish-arming", milestone, @"raw-import", @"collect-raw", classify, read };

fn argCount(command: Command) usize {
    return switch (command) {
        .@"declare-rows" => 1,
        .@"create-run" => 2,
        .@"declare-attempt" => 3,
        .@"publish-arming", .milestone => 5,
        .@"raw-import" => 6,
        .@"collect-raw", .read => 4,
        .classify => 5,
    };
}

fn readInput(io: std.Io, allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(INPUT_LIMIT)) catch return error.InputUnreadable;
}

fn openRoot(allocator: std.mem.Allocator, path: []const u8) !fd_t {
    const z = try allocator.dupeZ(u8, path);
    defer allocator.free(z);
    return store.openDir(linux.AT.FDCWD, z, .must_exist);
}

fn dispatch(io: std.Io, allocator: std.mem.Allocator, command: Command, args: []const []const u8) !void {
    switch (command) {
        .@"declare-rows" => {
            const specs = try readInput(io, allocator, args[0]);
            defer allocator.free(specs);
            const rows = try declareRowsJson(allocator, specs);
            defer allocator.free(rows);
            try writeFd(1, rows);
        },
        .@"create-run" => {
            const root = try openRoot(allocator, args[0]);
            defer store.closeFd(root);
            const bytes = try readInput(io, allocator, args[1]);
            defer allocator.free(bytes);
            try createRun(allocator, root, bytes);
            try writeFd(1, "{\"created\":true}\n");
        },
        .@"declare-attempt" => {
            const root = try openRoot(allocator, args[0]);
            defer store.closeFd(root);
            const bytes = try readInput(io, allocator, args[2]);
            defer allocator.free(bytes);
            try declareAttempt(allocator, root, args[1], bytes);
            try writeFd(1, "{\"declared\":true}\n");
        },
        .@"publish-arming", .milestone => {
            const root = try openRoot(allocator, args[0]);
            defer store.closeFd(root);
            const opened = try openAttempt(root, args[1], args[2], args[3]);
            defer opened.close();
            const bytes = try readInput(io, allocator, args[4]);
            defer allocator.free(bytes);
            if (command == .milestone) try appendMilestone(allocator, opened.attempt, bytes) else try publishArming(allocator, opened.attempt, bytes);
            try writeFd(1, "{\"published\":true}\n");
        },
        .@"raw-import" => {
            const root = try openRoot(allocator, args[0]);
            defer store.closeFd(root);
            const opened = try openAttempt(root, args[1], args[2], args[3]);
            defer opened.close();
            const name = try allocator.dupeZ(u8, args[4]);
            defer allocator.free(name);
            const source_path = try allocator.dupeZ(u8, args[5]);
            defer allocator.free(source_path);
            const rc = linux.openat(linux.AT.FDCWD, source_path.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0);
            if (linux.errno(rc) != .SUCCESS) return error.InputUnreadable;
            const source: fd_t = @intCast(rc);
            defer store.closeFd(source);
            const bytes = try rawImport(allocator, opened.attempt, name, source);
            var line: [512]u8 = undefined;
            try writeFd(1, try std.fmt.bufPrint(&line, "{{\"imported\":{d}}}\n", .{bytes}));
        },
        .@"collect-raw" => {
            const root = try openRoot(allocator, args[0]);
            defer store.closeFd(root);
            const opened = try openAttempt(root, args[1], args[2], args[3]);
            defer opened.close();
            const listing = try collectRawJson(allocator, opened.attempt);
            defer allocator.free(listing);
            try writeFd(1, listing);
        },
        .classify => {
            const root = try openRoot(allocator, args[0]);
            defer store.closeFd(root);
            const opened = try openAttempt(root, args[1], args[2], args[3]);
            defer opened.close();
            const result = try classify(allocator, opened, args[4]);
            defer allocator.free(result);
            try writeFd(1, result);
        },
        .read => {
            const root = try openRoot(allocator, args[0]);
            defer store.closeFd(root);
            const opened = try openAttempt(root, args[1], args[2], args[3]);
            defer opened.close();
            const json = try readJson(allocator, opened.attempt);
            defer allocator.free(json);
            try writeFd(1, json);
        },
    }
}

pub fn main(init: std.process.Init) u8 {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var args = std.process.Args.Iterator.initAllocator(init.minimal.args, allocator) catch {
        std.debug.print("cannot read process arguments\n", .{});
        return 2;
    };
    defer args.deinit();
    _ = args.skip();
    const command_text = args.next() orelse {
        std.debug.print(usage, .{});
        return 2;
    };
    const command = std.meta.stringToEnum(Command, command_text) orelse {
        std.debug.print(usage, .{});
        return 2;
    };
    var rest: [8][]const u8 = undefined;
    var count: usize = 0;
    while (args.next()) |arg| {
        if (count == rest.len) {
            std.debug.print(usage, .{});
            return 2;
        }
        rest[count] = arg;
        count += 1;
    }
    if (count != argCount(command)) {
        std.debug.print(usage, .{});
        return 2;
    }
    dispatch(init.io, allocator, command, rest[0..count]) catch |err| {
        std.debug.print("error: {s}\n", .{@errorName(err)});
        return if (err == error.AlreadyExists and command == .@"create-run") 3 else 1;
    };
    return 0;
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

const t = std.testing;
const fx = vm.fixtures;

test "raw names and boot identity probing are conservative" {
    try t.expect(validRawName("gen0.rr"));
    try t.expect(validRawName("recovery__recovery.jsonl"));
    try t.expect(!validRawName(""));
    try t.expect(!validRawName("."));
    try t.expect(!validRawName(".."));
    try t.expect(!validRawName("a/b"));
    try t.expect(!validRawName("late.tmp"));
    try t.expect(!validRawName("a\x00b"));
    try t.expect(validRawName("a" ** 200));
    try t.expect(!validRawName("a" ** 201));
    const boot = artifactBootId(t.allocator, "{\"boot_id\":\"" ++ fx.boot_id ++ "\",\"x\":1}\nmore\n").?;
    defer t.allocator.free(boot);
    try t.expectEqualStrings(fx.boot_id, boot);
    try t.expect(artifactBootId(t.allocator, fx.process_json) == null);
    try t.expect(artifactBootId(t.allocator, fx.a8Text("0")) == null);
    try t.expect(artifactBootId(t.allocator, "{\"boot_id\":7}\n") == null);
    try t.expect(artifactBootId(t.allocator, "") == null);
}

test "declare-rows derives every identity and refuses unknown fields" {
    const specs = [_]vm.RowSpec{ fx.spec(.zc4, 0), fx.spec(.off4, 0) };
    const json = try store.serialize(t.allocator, @as([]const vm.RowSpec, &specs));
    defer t.allocator.free(json);
    const rows_json = try declareRowsJson(t.allocator, json);
    defer t.allocator.free(rows_json);
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const rows = try std.json.parseFromSliceLeaky([]vm.RowEntry, arena.allocator(), rows_json, .{});
    try t.expectEqual(@as(usize, 2), rows.len);
    try t.expect(rows[0].row_spec_sha256.eql(try vm.rowSpecDigest(specs[0])));
    try t.expect(rows[1].row_id.eql(try vm.RowId.make(1, try vm.rowSpecDigest(specs[1]))));
    try vm.verifyRun(fx.run(rows));
    const extra = try std.mem.replaceOwned(u8, t.allocator, json, "\"family\":\"perf\"", "\"family\":\"perf\",\"winner\":\"zc8\"");
    defer t.allocator.free(extra);
    try t.expectError(error.MalformedArtifact, declareRowsJson(t.allocator, extra));
    try t.expectError(error.NoRows, declareRowsJson(t.allocator, "[]\n"));
}

const TempRoot = struct {
    path: [256]u8,
    len: usize,
    fd: fd_t,
    fn init() !TempRoot {
        var root: TempRoot = undefined;
        var ts: linux.timespec = undefined;
        _ = linux.clock_gettime(.MONOTONIC, &ts);
        const path = try std.fmt.bufPrintZ(&root.path, "/tmp/zl4-validation-cli-{d}-{d}{d}", .{ linux.getpid(), ts.sec, ts.nsec });
        root.len = path.len;
        if (linux.errno(linux.mkdir(path.ptr, 0o700)) != .SUCCESS) return error.TestDirectoryFailed;
        const rc = linux.openat(linux.AT.FDCWD, path.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
        if (linux.errno(rc) != .SUCCESS) return error.TestDirectoryFailed;
        root.fd = @intCast(rc);
        return root;
    }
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
                        store.closeFd(child);
                    }
                    _ = linux.unlinkat(dir, name_ptr, linux.AT.REMOVEDIR);
                } else {
                    _ = linux.unlinkat(dir, name_ptr, 0);
                }
            }
            if (!removed_any) break;
        }
    }
    fn deinit(self: *TempRoot) void {
        removeTree(self.fd);
        store.closeFd(self.fd);
        _ = linux.rmdir(self.path[0..self.len :0].ptr);
    }
    fn writeSource(self: *TempRoot, name: [:0]const u8, bytes: []const u8) !fd_t {
        const rc = linux.openat(self.fd, name.ptr, .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600);
        if (linux.errno(rc) != .SUCCESS) return error.TestDirectoryFailed;
        const fd: fd_t = @intCast(rc);
        try writeFd(fd, bytes);
        _ = linux.lseek(fd, 0, 0);
        return fd;
    }
};

fn serializeMilestone(allocator: std.mem.Allocator, attempt: vm.AttemptId, kind: vm.MilestoneKind, seq: u32, raw: ?[]const vm.ArtifactRef) ![]u8 {
    return store.serialize(allocator, fx.milestone(attempt, kind, seq, raw));
}

fn refFor(files: []const store.RawFile, name: []const u8, path: []const u8, producer: []const u8, subjects: []const []const u8, role: vm.ArtifactRole, keys: []const vm.EvidenceKey, domain: vm.ClockDomain) !vm.ArtifactRef {
    for (files) |f| if (std.mem.eql(u8, f.name, name)) return .{ .path = path, .bytes = f.bytes, .sha256 = f.sha256, .producer_actor_id = producer, .subject_actor_ids = subjects, .clock_domain = domain, .role = role, .evidence_keys = keys };
    return error.NotFound;
}

/// One attempt driven end to end through the typed operations. Returns the
/// parsed result classification.
fn driveAttempt(root: *TempRoot, rows: []const vm.RowEntry, row: usize, extra_raw: ?struct { name: [:0]const u8, content: []const u8, ref_keys: []const vm.EvidenceKey }) !vm.Classification {
    const gpa = t.allocator;
    const manifest = fx.manifest(rows[row]);
    const manifest_json = try store.serialize(gpa, manifest);
    defer gpa.free(manifest_json);
    try declareAttempt(gpa, root.fd, fx.run_id.slice(), manifest_json);
    const opened = try openAttempt(root.fd, fx.run_id.slice(), rows[row].row_id.slice(), "1");
    defer opened.close();
    var seq: u32 = 0;
    inline for (.{ vm.MilestoneKind.declared, vm.MilestoneKind.armed }) |kind| {
        const m = try serializeMilestone(gpa, manifest.attempt, kind, seq, null);
        defer gpa.free(m);
        try appendMilestone(gpa, opened.attempt, m);
        seq += 1;
    }
    const bins = fx.binaries(4);
    const arming_json = try store.serialize(gpa, fx.arming(manifest, &bins));
    defer gpa.free(arming_json);
    try publishArming(gpa, opened.attempt, arming_json);
    inline for (.{ vm.MilestoneKind.started, vm.MilestoneKind.stopped }) |kind| {
        const m = try serializeMilestone(gpa, manifest.attempt, kind, seq, null);
        defer gpa.free(m);
        try appendMilestone(gpa, opened.attempt, m);
        seq += 1;
    }
    var name_buffer: [64]u8 = undefined;
    const gen_name = try std.fmt.bufPrintZ(&name_buffer, "gen0-{d}.rr", .{row});
    const gen_src = try root.writeSource(gen_name, fx.a8Text("0"));
    defer store.closeFd(gen_src);
    try t.expectEqual(fx.a8Text("0").len, try rawImport(gpa, opened.attempt, "gen0.rr", gen_src));
    _ = linux.lseek(gen_src, 0, 0);
    try t.expectError(error.AlreadyExists, rawImport(gpa, opened.attempt, "gen0.rr", gen_src));
    var process_buffer: [64]u8 = undefined;
    const process_name = try std.fmt.bufPrintZ(&process_buffer, "process-{d}.json", .{row});
    const process_src = try root.writeSource(process_name, fx.process_json);
    defer store.closeFd(process_src);
    _ = try rawImport(gpa, opened.attempt, "process.json", process_src);
    if (extra_raw) |extra| {
        var extra_buffer: [64]u8 = undefined;
        const extra_name = try std.fmt.bufPrintZ(&extra_buffer, "extra-{d}", .{row});
        const extra_src = try root.writeSource(extra_name, extra.content);
        defer store.closeFd(extra_src);
        _ = try rawImport(gpa, opened.attempt, extra.name, extra_src);
    }
    const listing = try collectRawJson(gpa, opened.attempt);
    defer gpa.free(listing);
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const files = try std.json.parseFromSliceLeaky([]store.RawFile, arena.allocator(), listing, .{});
    var refs: [3]vm.ArtifactRef = undefined;
    refs[0] = try refFor(files, "gen0.rr", "raw/gen0.rr", "gen0", &fx.subject_gen0, .evidence, &fx.a8_keys, .monotonic);
    refs[1] = try refFor(files, "process.json", "raw/process.json", "proxy", &fx.subject_proxy, .proxy_process_provenance, &fx.no_keys, .none);
    var count: usize = 2;
    if (extra_raw) |extra| {
        var path_buffer: [128]u8 = undefined;
        const path = try std.fmt.bufPrint(&path_buffer, "raw/{s}", .{extra.name});
        refs[2] = try refFor(files, extra.name, try arena.allocator().dupe(u8, path), "proxy", &fx.subject_proxy, .evidence, extra.ref_keys, .monotonic);
        count = 3;
    }
    const collected = try serializeMilestone(gpa, manifest.attempt, .collected, seq, refs[0..count]);
    defer gpa.free(collected);
    try appendMilestone(gpa, opened.attempt, collected);
    const result_json = try classify(gpa, opened, fx.commit.slice());
    defer gpa.free(result_json);
    try t.expectError(error.AlreadyClassified, classify(gpa, opened, fx.commit.slice()));
    const result = try vm.parseResultLeaky(arena.allocator(), result_json);
    try t.expect(result.attempt.eql(manifest.attempt));
    try t.expectEqualStrings(vm.PRODUCT_DECISION, result.product_decision);
    const read_back = try readJson(gpa, opened.attempt);
    defer gpa.free(read_back);
    try t.expect(std.mem.indexOf(u8, read_back, "\"result_index\":0") != null);
    try t.expect(std.mem.indexOf(u8, read_back, "\"pending_tmp\":false") != null);
    try t.expect(std.mem.indexOf(u8, read_back, trimmed(result_json)) != null);
    return result.classification;
}

test "cli: the typed lifecycle publishes through the store and only the production verifier can make evidence present" {
    if (comptime !enabled) return error.SkipZigTest;
    var root = try TempRoot.init();
    defer root.deinit();
    const gpa = t.allocator;
    var reserved = fx.spec(.zc4, 1);
    const requirements = [_]vm.EvidenceRequirement{ fx.required_a8[0], .{ .key = .a4_transition_refcount, .subject_actor_id = "proxy", .producer_actor_id = "proxy" } };
    reserved.required_evidence = &requirements;
    const specs = [_]vm.RowSpec{ fx.spec(.zc4, 0), reserved };
    const specs_json = try store.serialize(gpa, @as([]const vm.RowSpec, &specs));
    defer gpa.free(specs_json);
    const rows_json = try declareRowsJson(gpa, specs_json);
    defer gpa.free(rows_json);
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const rows = try std.json.parseFromSliceLeaky([]vm.RowEntry, arena.allocator(), rows_json, .{});
    const run_json = try store.serialize(gpa, fx.run(rows));
    defer gpa.free(run_json);
    try createRun(gpa, root.fd, run_json);
    try t.expectError(error.AlreadyExists, createRun(gpa, root.fd, run_json));
    // a manifest with an extra field never reaches the store
    const manifest_json = try store.serialize(gpa, fx.manifest(rows[0]));
    defer gpa.free(manifest_json);
    const forged = try std.fmt.allocPrint(gpa, "{s},\"classification\":\"pass\"}}\n", .{manifest_json[0 .. manifest_json.len - 2]});
    defer gpa.free(forged);
    try t.expectError(error.MalformedArtifact, declareAttempt(gpa, root.fd, fx.run_id.slice(), forged));
    // a manifest for another run is refused by identity, not by path
    const other_run = try std.mem.replaceOwned(u8, gpa, manifest_json, fx.run_id.slice(), "ffffffffffffffffffffffffffffffff");
    defer gpa.free(other_run);
    try t.expectError(error.RunIdMismatch, declareAttempt(gpa, root.fd, fx.run_id.slice(), other_run));
    // complete armed byte-verified attempt: pass
    try t.expectEqual(vm.Classification.pass, try driveAttempt(&root, rows, 0, null));
    // A hand-written artifact claiming presence is unverifiable and never
    // present. A4 has a registered typed verifier, so what is recorded is that
    // verifier's own stated refusal; registry version 1 reported it under
    // `evidence.no_typed_verifier`, whose text was false for exactly this
    // case. The refusal is the missing validated attempt context, which is an
    // analyzer limit and keeps the row invalid -- pinned natively, on portable
    // analyzer logic, by `validation_trace_test.zig`'s round-trip fixture test
    // and `validation_manifest.zig`'s completeness test, because this suite
    // runs only on Linux and was not executed when the repair was written.
    const a4 = [_]vm.EvidenceKey{.a4_transition_refcount};
    try t.expectEqual(vm.Classification.invalid, try driveAttempt(&root, rows, 1, .{ .name = "worker.jsonl", .content = "{\"boot_id\":\"" ++ fx.boot_id ++ "\",\"present\":true,\"classification\":\"pass\"}\n", .ref_keys = &a4 }));
    const opened = try openAttempt(root.fd, fx.run_id.slice(), rows[1].row_id.slice(), "1");
    defer opened.close();
    const read_back = try readJson(gpa, opened.attempt);
    defer gpa.free(read_back);
    try t.expect(std.mem.indexOf(u8, read_back, "zl4.issue77.evidence.no_typed_verifier") == null);
    try t.expect(std.mem.indexOf(u8, read_back, "zl4.issue77.evidence.analyzer_limit") != null);
    try t.expect(std.mem.indexOf(u8, read_back, "\"state\":\"unverifiable\"") != null);
    try t.expect(std.mem.indexOf(u8, read_back, "\"classification\":\"invalid\"") != null);
    // an attempt that never reached collected cannot be classified
    try t.expectError(error.InvalidAttemptNumber, openAttempt(root.fd, fx.run_id.slice(), rows[0].row_id.slice(), "0"));
    try t.expectError(error.NotFound, openAttempt(root.fd, fx.run_id.slice(), rows[0].row_id.slice(), "2"));
}

test "cli: an aborted attempt classifies by its causal code and collects nothing" {
    if (comptime !enabled) return error.SkipZigTest;
    var root = try TempRoot.init();
    defer root.deinit();
    const gpa = t.allocator;
    const specs = [_]vm.RowSpec{fx.spec(.zc8, 0)};
    const specs_json = try store.serialize(gpa, @as([]const vm.RowSpec, &specs));
    defer gpa.free(specs_json);
    const rows_json = try declareRowsJson(gpa, specs_json);
    defer gpa.free(rows_json);
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const rows = try std.json.parseFromSliceLeaky([]vm.RowEntry, arena.allocator(), rows_json, .{});
    const run_json = try store.serialize(gpa, fx.run(rows));
    defer gpa.free(run_json);
    try createRun(gpa, root.fd, run_json);
    const manifest = fx.manifest(rows[0]);
    const manifest_json = try store.serialize(gpa, manifest);
    defer gpa.free(manifest_json);
    try declareAttempt(gpa, root.fd, fx.run_id.slice(), manifest_json);
    const opened = try openAttempt(root.fd, fx.run_id.slice(), rows[0].row_id.slice(), "1");
    defer opened.close();
    const declared = try serializeMilestone(gpa, manifest.attempt, .declared, 0, null);
    defer gpa.free(declared);
    try appendMilestone(gpa, opened.attempt, declared);
    // a gate code is not a causal abort; the store refuses it
    var gate = fx.aborted(manifest.attempt, 1, .gate_corrupt_bytes, .{});
    const gate_json = try store.serialize(gpa, gate);
    defer gpa.free(gate_json);
    try t.expectError(error.AbortCodeNotCausal, appendMilestone(gpa, opened.attempt, gate_json));
    gate = fx.aborted(manifest.attempt, 1, .arming_probe_unavailable, .{ .path = "/sys/kernel/tracing", .field = "perf" });
    gate.detail = "collector could not arm";
    const abort_json = try store.serialize(gpa, gate);
    defer gpa.free(abort_json);
    try appendMilestone(gpa, opened.attempt, abort_json);
    const result_json = try classify(gpa, opened, fx.commit.slice());
    defer gpa.free(result_json);
    const result = try vm.parseResultLeaky(arena.allocator(), result_json);
    try t.expectEqual(vm.Classification.unestablished, result.classification);
    try t.expectEqual(vm.ReasonCode.arming_probe_unavailable, result.reasons[0].code);
    try t.expectEqual(@as(usize, 0), result.inputs.raw_artifacts.len);
    try t.expectEqual(@as(usize, 0), result.evidence.len);
}
