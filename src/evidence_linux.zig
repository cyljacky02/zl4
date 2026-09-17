//! Linux evidence adapter. Legacy init retains JSON history; initStreaming
//! transfers one staging record into durable-ACK-protected transport.
//! Neither source publication nor source fsync establishes archive finality.
const std = @import("std");
const sys = @import("sys.zig");
const evidence = @import("evidence.zig");
const linux = sys.linux;
const live = @import("evidence_live.zig");
const cancellation = @import("evidence_cancel.zig");
const streaming = @import("evidence_stream.zig");
const codec = @import("evidence_codec.zig");

const enabled = @import("build_options").evidence_events != 0;

/// The prepared SQE is authoritative; chain shape is not opcode evidence.
pub fn sendOpcode(opcode: linux.IORING_OP) ?evidence.Opcode {
    return switch (opcode) {
        .SEND => .send,
        .SENDMSG => .sendmsg,
        .SEND_ZC => .send_zc,
        .SENDMSG_ZC => .sendmsg_zc,
        else => null,
    };
}
// Linux nsfs UAPI: NS_GET_PARENT and NS_GET_NSTYPE, kept local because
// Zig 0.16 does not expose these ioctl constants in std.os.linux.
const NS_GET_PARENT: usize = (0xB7 << 8) | 2;
const NS_GET_NSTYPE: usize = (0xB7 << 8) | 3;

pub const Captured = struct {
    snapshot: evidence.Snapshot,
    namespace_fd: sys.fd_t = -1,

    pub fn close(self: *Captured) void {
        if (comptime enabled) {
            if (self.namespace_fd >= 0) sys.closeFd(self.namespace_fd);
            self.namespace_fd = -1;
        }
    }
};

pub fn readLimits() evidence.Observation(evidence.LimitRead) {
    if (comptime !enabled) return .{};
    var result = evidence.Observation(evidence.LimitRead){ .begin_ns = nowNs() };
    var limits: linux.rlimit = undefined;
    const rc = linux.getrlimit(.MEMLOCK, &limits);
    result.end_ns = nowNs();
    if (linux.errno(rc) == .SUCCESS) {
        result.value = evidence.LimitRead.observed(limits.cur, limits.max);
    } else {
        result.errno = @intCast(@intFromEnum(linux.errno(rc)));
    }
    return result;
}

fn outcome(comptime T: type, rc: usize, begin: ?u64) evidence.Observation(T) {
    return if (linux.errno(rc) == .SUCCESS)
        .{ .begin_ns = begin, .end_ns = nowNs(), .value = @intCast(rc) }
    else
        .{ .begin_ns = begin, .end_ns = nowNs(), .errno = @intCast(@intFromEnum(linux.errno(rc))) };
}

pub fn captureSnapshot(worker: u32, id: u8, purpose: @FieldType(evidence.Snapshot, "purpose")) Captured {
    var captured = Captured{ .snapshot = .{ .worker = worker, .id = id, .purpose = purpose } };
    if (comptime !enabled) return captured;
    const s = &captured.snapshot;
    s.begin_ns = nowNs();
    const tid_at = nowNs();
    s.tid = outcome(u32, linux.syscall0(.gettid), tid_at);
    s.status = readStatus();
    s.limits = readLimits();
    const open_at = nowNs();
    const rc = linux.openat(linux.AT.FDCWD, "/proc/thread-self/ns/user", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    s.namespace.open = outcome(i32, rc, open_at);
    if (s.namespace.open.value) |fd| {
        captured.namespace_fd = fd;
        var st: linux.Statx = undefined;
        const stat_at = nowNs();
        const stat_rc = linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .INO = true }, &st);
        s.namespace.stat = .{ .begin_ns = stat_at, .end_ns = nowNs() };
        if (linux.errno(stat_rc) != .SUCCESS) {
            s.namespace.stat.errno = @intCast(@intFromEnum(linux.errno(stat_rc)));
        } else if (!st.mask.INO) {
            s.namespace.stat.error_name = "StatxInodeUnavailable";
        } else {
            // Device identity encoded as major in the high 32 bits, minor low.
            s.namespace.stat.value = .{ .dev = (@as(u64, st.dev_major) << 32) | st.dev_minor, .inode = st.ino };
        }
        const type_at = nowNs();
        s.namespace.namespace_type = outcome(u32, linux.ioctl(fd, NS_GET_NSTYPE, 0), type_at); // NS_GET_NSTYPE
        const parent_at = nowNs();
        s.namespace.parent = outcome(i32, linux.ioctl(fd, NS_GET_PARENT, 0), parent_at); // NS_GET_PARENT
        if (s.namespace.parent.value) |parent_fd| sys.closeFd(parent_fd);
    } else {
        s.namespace.stat.error_name = "NamespaceOpenUnavailable";
        s.namespace.namespace_type.error_name = "NamespaceOpenUnavailable";
        s.namespace.parent.error_name = "NamespaceOpenUnavailable";
    }
    s.end_ns = nowNs();
    return captured;
}

fn readStatus() evidence.ThreadStatus {
    var result = evidence.ThreadStatus{};
    if (comptime !enabled) return result;
    const at = nowNs();
    result.open = outcome(i32, linux.openat(linux.AT.FDCWD, "/proc/thread-self/status", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0), at);
    const fd = result.open.value orelse {
        result.read.error_name = "StatusOpenUnavailable";
        return result;
    };
    defer sys.closeFd(fd);
    var bytes: [16384]u8 = undefined;
    var used: usize = 0;
    result.read.begin_ns = nowNs();
    while (used < bytes.len) {
        const rc = linux.read(fd, bytes[used..].ptr, bytes.len - used);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS) {
            result.read.errno = @intCast(@intFromEnum(linux.errno(rc)));
            result.read.end_ns = nowNs();
            return result;
        }
        if (rc == 0) break;
        used += rc;
    }
    result.read.end_ns = nowNs();
    if (used == bytes.len) {
        result.read.error_name = "StatusTooLarge";
        return result;
    }
    result.read.value = used;
    inline for (.{ .{ "cap_eff", "CapEff:" }, .{ "cap_bnd", "CapBnd:" }, .{ "uid", "Uid:" }, .{ "gid", "Gid:" } }) |field| {
        const dest = &@field(result, field[0]);
        dest.begin_ns = result.read.begin_ns;
        dest.end_ns = result.read.end_ns;
        dest.error_name = "StatusFieldMissing";
        var lines = std.mem.tokenizeScalar(u8, bytes[0..used], '\n');
        while (lines.next()) |line| {
            if (!std.mem.startsWith(u8, line, field[1])) continue;
            const text = std.mem.trim(u8, line[field[1].len..], " \t\r");
            if (comptime std.mem.startsWith(u8, field[0], "cap")) {
                if (std.fmt.parseInt(u64, text, 16)) |v| {
                    dest.value = v;
                    dest.error_name = null;
                } else |_| dest.error_name = "StatusFieldMalformed";
            } else {
                var ids: [4]u32 = undefined;
                var tokens = std.mem.tokenizeAny(u8, text, " \t");
                var n: usize = 0;
                while (tokens.next()) |token| {
                    if (n == 4) {
                        n = 5;
                        break;
                    }
                    ids[n] = std.fmt.parseInt(u32, token, 10) catch break;
                    n += 1;
                }
                if (n == 4) {
                    dest.value = ids;
                    dest.error_name = null;
                } else dest.error_name = "StatusFieldMalformed";
            }
            break;
        }
    }
    return result;
}

/// Synchronous main-thread observation and the existing soft-to-hard policy.
/// No observation error is a relay startup error, including failed readback.
pub fn observeStartup() evidence.ProcessProvenance {
    var p = evidence.ProcessProvenance{};
    if (comptime !enabled) return p;
    p.begin_ns = nowNs();
    var id: evidence.RunId = undefined;
    var used: usize = 0;
    while (used < id.len) {
        const rc = linux.getrandom(id[used..].ptr, id.len - used, 0);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS) {
            p.run_id_errno = @intCast(@intFromEnum(linux.errno(rc)));
            break;
        }
        if (rc == 0) {
            p.run_id_error = "EntropyUnavailable";
            break;
        }
        used += rc;
    }
    if (used == id.len) p.run_id = id;
    var uts: linux.utsname = undefined;
    p.kernel_release.begin_ns = nowNs();
    const uname_rc = linux.uname(&uts);
    p.kernel_release.end_ns = nowNs();
    if (linux.errno(uname_rc) == .SUCCESS) {
        p.kernel_release.value = .{ .bytes = uts.release[0..64].* };
    } else p.kernel_release.errno = @intCast(@intFromEnum(linux.errno(uname_rc)));
    var main_capture = captureSnapshot(0, 2, .exit);
    defer main_capture.close();
    p.main_tid = main_capture.snapshot.tid;
    p.main_status = main_capture.snapshot.status;
    p.main_namespace = main_capture.snapshot.namespace;
    p.memlock.before = main_capture.snapshot.limits;
    if (p.memlock.before.value) |limit| {
        switch (limit) {
            .values => |v| if (v.soft < v.hard) {
                p.memlock.attempted = true;
                p.memlock.requested = evidence.LimitRead.observed(v.hard, v.hard);
                const requested = linux.rlimit{ .cur = v.hard, .max = v.hard };
                const at = nowNs();
                p.memlock.setter = outcome(i32, linux.setrlimit(.MEMLOCK, &requested), at);
            },
            else => {},
        }
    }
    p.memlock.after = readLimits(); // independent even if before/set failed
    p.end_ns = nowNs();
    return p;
}

pub fn writeProcess(directory: []const u8, p: evidence.ProcessProvenance) !void {
    if (comptime !enabled) return;
    var path: [4096]u8 = undefined;
    const name = try std.fmt.bufPrintZ(&path, "{s}", .{directory});
    const dir_rc = linux.openat(linux.AT.FDCWD, name, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(dir_rc) != .SUCCESS) return error.ProvenanceDirectoryOpenFailed;
    const dir_fd: sys.fd_t = @intCast(dir_rc);
    defer sys.closeFd(dir_fd);
    const rc = linux.openat(dir_fd, "process.json", .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600);
    if (linux.errno(rc) != .SUCCESS) return error.ProvenanceOpenFailed;
    const fd: sys.fd_t = @intCast(rc);
    defer sys.closeFd(fd);
    var buffer: [8192]u8 = undefined;
    var sink = FileWriter{ .fd = fd, .writer = .{ .vtable = &.{ .drain = FileWriter.drain }, .buffer = &buffer } };
    try std.json.Stringify.value(p, .{}, &sink.writer);
    try sink.writer.writeByte('\n');
    try sink.writer.flush();
    if (linux.errno(linux.fsync(fd)) != .SUCCESS) return error.ProvenanceFileSyncFailed;
    if (linux.errno(linux.fsync(dir_fd)) != .SUCCESS) return error.ProvenanceDirectorySyncFailed;
}

pub fn publishStartup(directory: []const u8) ?evidence.RunId {
    if (comptime !enabled) return null;
    const p = observeStartup();
    writeProcess(directory, p) catch |err| sys.err("process provenance unavailable: {s}; relay continues", .{@errorName(err)});
    if (p.run_id == null) sys.warn("process provenance run identity unknown", .{});
    if (p.memlock.before.errno != null or p.memlock.setter.errno != null or p.memlock.after.errno != null)
        sys.warn("process memlock observation/raise failed; see per-source provenance errors", .{});
    return p.run_id;
}

pub const Trace = struct {
    recorder: evidence.Recorder = .{},
    cancels: cancellation.Ledger = .{},
    /// The only topology: two setup attempts and the worker-thread exit.
    snapshots: [3]evidence.Snapshot = undefined,
    setup_attempts: u8 = 0,
    mem: []align(sys.page_size) u8 = &.{},
    fd: sys.fd_t = -1,
    failed: bool = false,
    journal: live.Journal = .{},
    stream: ?streaming.Journal = null,
    stream_config: ?StreamConfig = null,
    snapshots_published: [3]bool = @splat(false),

    live_started: bool = false,
    published: usize = 0,
    health_sequence: u64 = 0,
    health_last_ns: ?u64 = null,
    health_period_ns: u64 = 0,
    health_published_ns: ?u64 = null,
    health_suppressed: u64 = 0,
    health_waiting: bool = false,
    health_errors: [6]i128 = @splat(0),

    pub const StreamConfig = struct {
        run_id: ?evidence.RunId,
        ring_bytes: usize,
        pool_capacity: u32,
        buffer_capacity: u32,
        slots: u8,
    };

    pub fn init(directory: []const u8, worker: u32, capacity: u24) !Trace {
        if (capacity == 0) return error.EmptyEvidenceCapacity;
        var path: [4096]u8 = undefined;
        const name = try std.fmt.bufPrintZ(&path, "{s}/worker-{d}.jsonl", .{ directory, worker });
        // Each row needs a fresh directory. Never overwrite a previous attempt.
        const rc = linux.openat(linux.AT.FDCWD, name, .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .EXCL = true,
            .CLOEXEC = true,
        }, 0o600);
        if (linux.errno(rc) != .SUCCESS) return error.EvidenceOpenFailed;
        const fd: sys.fd_t = @intCast(rc);
        errdefer sys.closeFd(fd);
        var trace = try allocate(worker, capacity, capacity);
        errdefer sys.unmap(trace.mem);
        trace.journal = try live.Journal.init(directory, worker, capacity);
        trace.fd = fd;
        return trace;
    }

    fn allocate(worker: u32, record_capacity: usize, cancel_capacity: u24) !Trace {
        if (cancel_capacity == 0) return error.EmptyEvidenceCapacity;
        const record_bytes = try std.math.mul(usize, record_capacity, @sizeOf(evidence.Record));
        const cancel_offset = std.mem.alignForward(usize, record_bytes, @alignOf(cancellation.Entry));
        const bytes = try std.math.add(usize, cancel_offset, try cancellation.Ledger.storageBytes(cancel_capacity));
        const mem = try sys.mapAnon(bytes);
        errdefer sys.unmap(mem);
        const records: [*]evidence.Record = @ptrCast(@alignCast(mem.ptr));
        const entries: [*]cancellation.Entry = @ptrCast(@alignCast(mem.ptr + cancel_offset));
        const cancels = try cancellation.Ledger.init(entries[0..cancel_capacity]);
        return .{ .recorder = evidence.Recorder.init(worker, records[0..record_capacity]), .cancels = cancels, .mem = mem };
    }

    /// Caller must own containment before init: creation itself publishes.
    /// Only one staging record is retained; the independent ledger survives it.
    pub fn initStreaming(directory: []const u8, worker: u32, cancel_capacity: u24, config: StreamConfig) !Trace {
        var trace = try allocate(worker, 1, cancel_capacity);
        errdefer sys.unmap(trace.mem);
        trace.stream = try streaming.Journal.init(directory, worker, config.run_id orelse @splat(0), config.ring_bytes);
        trace.stream_config = config;
        trace.recorder.run_id = config.run_id;
        if (config.run_id == null) trace.flag(2);
        trace.publishRetained();
        return trace;
    }

    pub inline fn record(self: *Trace, event: evidence.Event) ?u64 {
        const sequence = self.recorder.record(nowNs(), event);
        self.publishRetained();
        return sequence;
    }

    pub const CancelSubmission = struct { sequence: u64, token: u56 };

    /// The SQE is prepared but not submitted yet. Losing correlation never
    /// changes cancellation behavior: the caller leaves its completion ignored,
    /// while the recorder failure becomes sticky before returning.
    pub fn cancelSubmitted(self: *Trace, event: evidence.Event, comptime operation: u6) ?CancelSubmission {
        std.debug.assert(event.kind == .cancel_submitted and event.target_user_data != null);
        if (!self.recorder.enabled) return null;
        const sequence = std.math.add(u64, self.recorder.attempted, 1) catch {
            self.recorder.sequence_exhausted = true;
            self.recorder.uncorrelated_cancels += 1;
            self.publishRetained();
            return null;
        };
        var submitted = event;
        const token = self.cancels.reserve(sequence, .{
            .target_user_data = event.target_user_data.?,
            .connection = event.connection,
            .generation = event.generation,
            .direction = event.direction,
            .slot = event.slot,
        }) catch {
            submitted.user_data = 0; // caller preserves its ignore completion tag
            _ = self.recorder.record(nowNs(), submitted);
            self.recorder.uncorrelated_cancels += 1;
            self.publishRetained();
            return null;
        };
        // Retain the exact SQE tag BEFORE it can reach the kernel. After a hard
        // stop, a raw CQE can still be joined without the in-memory ledger.
        submitted.user_data = cancellation.userData(token, operation);
        if (self.recorder.record(nowNs(), submitted) == null) {
            _ = self.cancels.complete(token) catch unreachable; // never issued
            self.publishRetained();
            return null;
        }
        self.publishRetained();
        return .{ .sequence = sequence, .token = token };
    }

    /// Only the matching incarnation consumes an owner. Recording loss remains
    /// explicit even after the observed cancel CQE retires its ledger entry.
    pub fn cancelCompleted(self: *Trace, token: u56, result: i32, flags: u32) ?u64 {
        const correlation = self.cancels.complete(token) catch null;
        const sequence = self.recorder.cancelCompleted(nowNs(), correlation, result, flags);
        self.publishRetained();
        return sequence;
    }

    pub const HealthPhase = enum { loop_entry, wait_enter, wait_return, wait_error, copy_error, iteration_end, loop_exit, ring_unusable, submit_error, worker_stopped, worker_init_failed };

    /// Called synchronously by the sole Stats writer. These are observations,
    /// not a healthy Boolean or proof of progress between observation points.
    pub fn health(self: *Trace, stats: *const @import("metrics.zig").Stats, phase: HealthPhase, error_name: ?[]const u8) void {
        if (self.journal.fd < 0 and self.stream == null) return;
        self.healthAt(stats, phase, error_name, nowNs());
    }

    // Explicit clock seam: tests exercise the actual publication path without
    // wall-clock races. Production calls only health at the existing Stats sites.
    fn healthAt(self: *Trace, stats: *const @import("metrics.zig").Stats, phase: HealthPhase, error_name: ?[]const u8, ns: ?u64) void {
        self.publishRetained();
        const clock_fault = ns == null or (self.health_last_ns != null and ns.? < self.health_last_ns.?);
        if (clock_fault) {
            self.flag(2);
        }
        // Keep the last successful observation across failed reads, so a
        // regression after a failed read remains detectable as well.
        if (ns != null) self.health_last_ns = ns;
        switch (phase) {
            .wait_enter => self.health_waiting = true,
            .wait_return, .wait_error, .loop_exit, .worker_stopped, .worker_init_failed => self.health_waiting = false,
            else => {},
        }
        const errors: [6]i128 = .{ stats.io_errors.get(), stats.stale_gen.get(), stats.stale_free.get(), stats.bundle_desync.get(), stats.sq_full.get(), stats.cq_overflow.get() };
        const changed = !std.mem.eql(i128, &errors, &self.health_errors);
        self.health_errors = errors;
        const notable = clock_fault or changed or error_name != null or switch (phase) {
            .loop_exit, .worker_stopped, .worker_init_failed, .wait_error, .copy_error, .ring_unusable, .submit_error => true,
            else => false,
        };
        if (!notable and self.health_sequence != 0 and self.health_period_ns != 0 and
            self.health_published_ns != null and ns.? >= self.health_published_ns.? and
            ns.? - self.health_published_ns.? < self.health_period_ns)
        {
            self.health_suppressed = std.math.add(u64, self.health_suppressed, 1) catch {
                self.flag(1);
                return;
            };
            return;
        }
        const sequence = std.math.add(u64, self.health_sequence, 1) catch {
            self.flag(1);
            return;
        };
        self.publishHealth(.{ .kind = "health", .version = 2, .period_ns = self.health_period_ns, .suppressed = self.health_suppressed, .waiting = self.health_waiting, .worker = self.recorder.worker, .sequence = sequence, .monotonic_ns = ns, .record_sequence = self.recorder.attempted, .phase = phase, .error_name = error_name, .counters = .{ .io_errors = stats.io_errors.get(), .stale_gen = stats.stale_gen.get(), .stale_free = stats.stale_free.get(), .bundle_desync = stats.bundle_desync.get(), .sq_full = stats.sq_full.get(), .cq_overflow = stats.cq_overflow.get() }, .scenario_counters = .{ .timeouts = stats.timeouts.get(), .peer_resets = stats.peer_resets.get(), .buf_exhausted = stats.buf_exhausted.get(), .zc_enomem = stats.zc_enomem.get() }, .progress = .{ .loop_iterations = stats.loop_iterations.get(), .enters = stats.enters.get(), .cqes = stats.cqes.get(), .bytes_up = stats.bytes_up.get(), .bytes_down = stats.bytes_down.get(), .conns_accepted = stats.conns_accepted.get(), .conns_closed = stats.conns_closed.get() } }) catch {
            self.failed = true;
            return;
        };
        self.health_sequence = sequence;
        self.health_published_ns = ns;
    }

    fn flag(self: *Trace, bits: u64) void {
        self.failed = true;
        if (self.stream) |*stream| stream.flag(bits) else self.journal.flag(bits);
    }

    fn streamJson(self: *Trace, kind: streaming.Kind, value: anytype, comptime capacity: usize) !void {
        errdefer self.flag(1);
        var scratch: [capacity]u8 = undefined;
        var writer = std.Io.Writer.fixed(&scratch);
        try std.json.Stringify.value(value, .{}, &writer);
        _ = try self.stream.?.append(kind, writer.buffered());
    }

    fn publishHealth(self: *Trace, value: anytype) !void {
        if (self.stream != null) {
            try self.streamJson(.health, value, live.health_payload_bytes);
        } else {
            try self.journal.appendBounded(value, live.health_payload_bytes);
        }
    }

    fn publish(self: *Trace, value: anytype) void {
        self.journal.append(value) catch {
            self.failed = true;
        };
    }

    fn publishRetained(self: *Trace) void {
        if (self.stream != null) {
            self.publishStaging() catch self.flag(1);
            return;
        }
        if (self.journal.fd < 0) return; // in-memory fixtures / disabled owner
        if (!self.live_started) {
            // Worker sets run_id after init, before any setup/recording.
            self.publish(.{ .kind = "header", .schema = "zl4-live-evidence", .version = 1, .run_id = self.recorder.run_id, .worker = self.recorder.worker, .pid = linux.getpid(), .tid = linux.gettid(), .capacity = self.recorder.storage.len, .clock = "MONOTONIC" });
            self.live_started = true;
        }
        if (!self.recorder.summary().loss_free) self.flag(2);
        while (self.published < self.recorder.used) : (self.published += 1) {
            const entry = self.recorder.records()[self.published];
            if (entry.event.snapshot_id) |id| {
                if (id >= self.snapshots.len) {
                    self.journal.flag(1);
                    self.failed = true;
                    return;
                }
                self.publish(.{ .kind = "snapshot", .snapshot = self.snapshots[id] });
            }
            self.publish(.{ .kind = "event", .record = entry });
        }
    }

    fn publishStaging(self: *Trace) !void {
        if (!self.recorder.summary().loss_free) {
            self.flag(2);
            return; // No potentially blocking diagnostic I/O on the record path.
        }
        if (self.failed) return;
        if (!self.live_started) {
            const config = self.stream_config.?;
            try self.streamJson(.metadata, .{ .kind = "header", .schema = "zl4-stream-evidence", .version = 2, .run_id = self.recorder.run_id, .worker = self.recorder.worker, .pid = linux.getpid(), .tid = linux.gettid(), .evidence_events = self.cancels.storage.len, .record_staging_capacity = 1, .pool_capacity = config.pool_capacity, .buffer_capacity = config.buffer_capacity, .slots = config.slots, .cancel_capacity = self.cancels.storage.len, .clock = "MONOTONIC" }, 16384);
            self.live_started = true;
        }
        while (self.recorder.used != 0) {
            const entry = self.recorder.records()[0];
            if (entry.event.snapshot_id) |id| {
                if (id >= self.snapshots.len) return error.InvalidSnapshot;
                if (!self.snapshots_published[id]) {
                    try self.streamJson(.snapshot, .{ .kind = "snapshot", .snapshot = self.snapshots[id] }, 16384);
                    self.snapshots_published[id] = true;
                }
            }
            var payload: [119]u8 = undefined;
            const encoded = try codec.encode(entry, &payload);
            _ = try self.stream.?.append(.record, encoded);
            // Only the committed ring now owns the last copy. Reuse of ring
            // bytes remains exclusively gated by the external durable ACK.
            try self.recorder.consumePublished(1);
        }
    }

    fn finishStreaming(self: *Trace) void {
        defer {
            if (self.failed) self.stream.?.flag(4);
            self.stream.?.seal() catch {
                self.failed = true;
            };
            self.stream.?.close() catch {
                self.failed = true;
                sys.err("worker {d}: stream source sync failed; not an archive witness", .{self.recorder.worker});
            };
            self.stream = null;
            sys.unmap(self.mem);
            self.mem = &.{};
            self.recorder = .{};
            self.cancels = .{};
        }
        if (self.recorder.sequence_exhausted)
            sys.err("worker {d}: evidence sequence exhausted", .{self.recorder.worker});
        self.publishRetained();
        self.streamJson(.summary, .{ .kind = "summary", .summary = self.recorder.summary(), .sequence_exhausted = self.recorder.sequence_exhausted }, 16384) catch self.flag(1);
    }

    pub fn finish(self: *Trace) void {
        if (self.stream != null) {
            self.finishStreaming();
            return;
        }
        if (self.fd < 0) return;
        defer {
            if (self.failed) self.journal.flag(4);
            self.journal.close() catch {
                self.failed = true;
                sys.err("worker {d}: live evidence sync failed", .{self.recorder.worker});
            };
            sys.closeFd(self.fd);
            self.fd = -1;
            sys.unmap(self.mem);
            self.mem = &.{};
            self.recorder = .{};
            self.cancels = .{};
        }
        self.recorder.snapshots = &self.snapshots;
        self.publishRetained();
        const summary = self.recorder.summary();
        self.publish(.{ .kind = "summary", .summary = summary });
        if (!summary.loss_free) {
            self.failed = true;
            sys.err("worker {d}: invalid evidence: dropped={d} clock_regressions={d} clock_failures={d} uncorrelated_cancels={d} sequence_exhausted={}", .{
                summary.worker, summary.dropped, summary.clock_regressions, summary.clock_failures, summary.uncorrelated_cancels, self.recorder.sequence_exhausted,
            });
        }
        var buffer: [8192]u8 = undefined;
        var sink = FileWriter{ .fd = self.fd, .writer = .{ .vtable = &.{ .drain = FileWriter.drain }, .buffer = &buffer } };
        self.recorder.serialize(&sink.writer) catch {
            self.failed = true;
            sys.err("worker {d}: evidence serialization failed; artifact incomplete", .{self.recorder.worker});
            return;
        };
        if (linux.errno(linux.fsync(self.fd)) != .SUCCESS) {
            self.failed = true;
            sys.err("worker {d}: evidence fsync failed; artifact not established", .{self.recorder.worker});
        }
    }
};

test "stream Trace transfers one staging record repeatedly without legacy history export" {
    if (@import("builtin").os.tag != .linux or @import("builtin").cpu.arch != .x86_64) return error.SkipZigTest;
    var path: [96]u8 = undefined;
    const directory = try std.fmt.bufPrintZ(&path, "/tmp/zl4-trace-stream-{d}-{d}", .{ linux.getpid(), nowNs().? });
    if (linux.errno(linux.mkdir(directory, 0o700)) != .SUCCESS) return error.TestDirectoryFailed;
    defer _ = linux.rmdir(directory);
    var file_path: [160]u8 = undefined;
    defer {
        inline for (.{ "stream", "ack" }) |suffix| {
            const name = std.fmt.bufPrintZ(&file_path, "{s}/worker-3.{s}", .{ directory, suffix }) catch unreachable;
            _ = linux.unlink(name);
        }
    }
    var trace = try Trace.initStreaming(directory, 3, 8, .{ .run_id = @splat(7), .ring_bytes = 65536, .pool_capacity = 32, .buffer_capacity = 64, .slots = 4 });
    defer trace.finish();
    try std.testing.expectEqual(@as(usize, 1), trace.recorder.storage.len);
    try std.testing.expectEqual(@as(i32, -1), trace.fd);
    try std.testing.expectEqual(@as(i32, -1), trace.journal.fd);
    trace.snapshots[0] = .{ .worker = 3, .id = 0, .purpose = .setup };
    for (0..100) |i| {
        try std.testing.expectEqual(@as(?u64, i + 1), trace.record(.{ .kind = .completion, .snapshot_id = if (i < 2) 0 else null }));
        try std.testing.expectEqual(@as(usize, 0), trace.recorder.used);
    }
    try std.testing.expectEqual(@as(u64, 100), trace.recorder.summary().recorded);
    var output: [8192]u8 = undefined;
    var writer = std.Io.Writer.fixed(&output);
    try std.testing.expectError(error.IncompleteRetainedHistory, trace.recorder.serialize(&writer));
    const stats = @import("metrics.zig").Stats{};
    trace.health(&stats, .loop_entry, null);
    try std.testing.expectEqual(@as(u64, 1), trace.health_sequence);
    trace.finish();
    try std.testing.expect(!trace.failed);
    try std.testing.expect(trace.stream == null);
    const source = try std.fmt.bufPrintZ(&file_path, "{s}/worker-3.stream", .{directory});
    const rc = linux.openat(linux.AT.FDCWD, source, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return error.TestReadFailed;
    const source_fd: i32 = @intCast(rc);
    defer sys.closeFd(source_fd);
    var bytes: [65536 + 64]u8 = undefined;
    try std.testing.expectEqual(bytes.len, linux.pread(source_fd, &bytes, bytes.len, 0));
    try std.testing.expectEqualStrings("ZL4STRM2", bytes[0..8]);
    try std.testing.expectEqual(@as(u64, 0), streaming.get(&bytes, 32));
    try std.testing.expectEqual(@as(u64, 104), streaming.get(&bytes, 40));
    try std.testing.expectEqual(@as(u64, 104), streaming.get(&bytes, 48));
    try std.testing.expectEqual(@as(u64, 1), streaming.get(&bytes, 56));
    const transport = @import("evidence_transport.zig");
    const end = streaming.get(&bytes, 24);
    var cursor: usize = 0;
    var sequence: u64 = 0;
    var records: u64 = 0;
    while (cursor < end) {
        const size = try transport.frameSize(@enumFromInt(streaming.get(&bytes, 64 + cursor + 24)), streaming.get(&bytes, 64 + cursor + 16));
        const frame = try transport.decodeFrame(bytes[64 + cursor ..][0..size]);
        sequence += 1;
        try std.testing.expectEqual(sequence, frame.descriptor.sequence);
        try std.testing.expectEqual(cursor, frame.descriptor.logical_start);
        if (frame.kind == .record) {
            records += 1;
            const record = try codec.decode(frame.payload);
            try std.testing.expectEqual(records, record.sequence);
            try std.testing.expectEqual(@as(u32, 3), record.worker);
            try std.testing.expectEqual(evidence.Kind.completion, record.event.kind);
        } else {
            const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, frame.payload, .{});
            defer parsed.deinit();
            const row = parsed.value.object;
            switch (frame.kind) {
                .metadata => {
                    try std.testing.expectEqual(@as(u64, 1), sequence);
                    try std.testing.expectEqual(@as(usize, 14), row.count());
                    try std.testing.expectEqualStrings("zl4-stream-evidence", row.get("schema").?.string);
                    try std.testing.expectEqual(@as(i64, 2), row.get("version").?.integer);
                    try std.testing.expectEqual(@as(i64, 1), row.get("record_staging_capacity").?.integer);
                    try std.testing.expectEqual(@as(i64, 8), row.get("cancel_capacity").?.integer);
                    try std.testing.expectEqual(@as(i64, 8), row.get("evidence_events").?.integer);
                    try std.testing.expectEqual(@as(i64, 32), row.get("pool_capacity").?.integer);
                    try std.testing.expectEqual(@as(i64, 64), row.get("buffer_capacity").?.integer);
                    try std.testing.expectEqual(@as(i64, 4), row.get("slots").?.integer);
                    try std.testing.expectEqual(@as(usize, 16), row.get("run_id").?.array.items.len);
                },
                .snapshot => {
                    try std.testing.expectEqual(@as(u64, 2), sequence);
                    try std.testing.expectEqual(@as(usize, 2), row.count());
                    try std.testing.expectEqual(@as(i64, 0), row.get("snapshot").?.object.get("id").?.integer);
                },
                .health => {
                    try std.testing.expectEqual(@as(u64, 103), sequence);
                    try std.testing.expect(frame.payload.len <= live.health_payload_bytes);
                    const fields = .{ "kind", "version", "period_ns", "suppressed", "waiting", "worker", "sequence", "monotonic_ns", "record_sequence", "phase", "error_name", "counters", "scenario_counters", "progress" };
                    try std.testing.expectEqual(fields.len, row.count());
                    inline for (fields) |field| try std.testing.expect(row.contains(field));
                    try std.testing.expectEqual(@as(i64, 2), row.get("version").?.integer);
                    try std.testing.expectEqual(@as(i64, 100), row.get("record_sequence").?.integer);
                },
                .summary => {
                    try std.testing.expectEqual(@as(u64, 104), sequence);
                    try std.testing.expectEqual(@as(usize, 3), row.count());
                    try std.testing.expect(!row.get("sequence_exhausted").?.bool);
                    try std.testing.expectEqual(@as(i64, 100), row.get("summary").?.object.get("recorded").?.integer);
                    try std.testing.expect(row.get("summary").?.object.get("loss_free").?.bool);
                },
                .record => unreachable,
            }
        }
        cursor += size;
    }
    try std.testing.expectEqual(end, cursor);
    try std.testing.expectEqual(@as(u64, 100), records);
    const legacy = try std.fmt.bufPrintZ(&file_path, "{s}/worker-3.jsonl", .{directory});
    try std.testing.expectEqual(linux.E.NOENT, linux.errno(linux.openat(linux.AT.FDCWD, legacy, .{ .ACCMODE = .RDONLY }, 0)));
}

test "stream Trace preserves cancellation correlation independently of consumed history" {
    if (@import("builtin").os.tag != .linux or @import("builtin").cpu.arch != .x86_64) return error.SkipZigTest;
    var fixture = try StreamFixture.init();
    defer fixture.deinit();
    var trace = try Trace.initStreaming(fixture.directory(), 3, 1, .{ .run_id = @splat(7), .ring_bytes = 65536, .pool_capacity = 32, .buffer_capacity = 64, .slots = 4 });
    defer trace.finish();
    const first = trace.cancelSubmitted(.{ .kind = .cancel_submitted, .target_user_data = 123, .connection = 4, .generation = 5, .direction = 1 }, 13).?;
    try std.testing.expectEqual(@as(u64, 1), first.sequence);
    try std.testing.expectEqual(@as(usize, 0), trace.recorder.used);
    for (0..50) |_| _ = trace.record(.{ .kind = .completion });
    try std.testing.expectEqual(@as(?u64, 52), trace.cancelCompleted(first.token, -2, 0));
    const next = trace.cancelSubmitted(.{ .kind = .cancel_submitted, .target_user_data = 456 }, 13).?;
    try std.testing.expect(first.token != next.token);
    try std.testing.expectEqual(@as(?u64, 54), trace.cancelCompleted(next.token, -114, 0));
    const ring = &trace.stream.?.ring;
    const transport = @import("evidence_transport.zig");
    var start: u64 = 0;
    var scratch: [transport.max_frame]u8 = undefined;
    var found: usize = 0;
    while (start < ring.published) {
        const frame = try transport.decodeFrame(try ring.copyFrame(start, &scratch));
        if (frame.kind == .record) {
            const record = try codec.decode(frame.payload);
            if (record.sequence == 1) try std.testing.expectEqual(@as(?u64, cancellation.userData(first.token, 13)), record.event.user_data);
            if (record.event.kind == .cancel_completed) {
                found += 1;
                try std.testing.expectEqual(@as(?u64, if (found == 1) 123 else 456), record.event.target_user_data);
                try std.testing.expectEqual(@as(?u64, if (found == 1) 1 else 53), record.event.cause_sequence);
            }
        }
        start = frame.descriptor.logical_end;
    }
    try std.testing.expectEqual(@as(usize, 2), found);
    trace.finish();
    try std.testing.expect(!trace.failed);
}

const StreamFixture = struct {
    path: [96]u8,
    len: usize,
    fn init() !StreamFixture {
        var fixture: StreamFixture = undefined;
        const name = try std.fmt.bufPrintZ(&fixture.path, "/tmp/zl4-trace-fault-{d}-{d}", .{ linux.getpid(), nowNs().? });
        fixture.len = name.len;
        if (linux.errno(linux.mkdir(name, 0o700)) != .SUCCESS) return error.TestDirectoryFailed;
        return fixture;
    }
    fn directory(self: *const StreamFixture) [:0]const u8 {
        return self.path[0..self.len :0];
    }
    fn deinit(self: *const StreamFixture) void {
        var path: [160]u8 = undefined;
        inline for (.{ "stream", "ack" }) |suffix| {
            const name = std.fmt.bufPrintZ(&path, "{s}/worker-3.{s}", .{ self.directory(), suffix }) catch unreachable;
            _ = linux.unlink(name);
        }
        _ = linux.rmdir(self.directory());
    }
};

test "stream Trace overflow keeps unpublished staging and never reuses unacknowledged bytes" {
    if (@import("builtin").os.tag != .linux or @import("builtin").cpu.arch != .x86_64) return error.SkipZigTest;
    var fixture = try StreamFixture.init();
    defer fixture.deinit();
    var trace = try Trace.initStreaming(fixture.directory(), 3, 1, .{ .run_id = @splat(7), .ring_bytes = 65536, .pool_capacity = 32, .buffer_capacity = 64, .slots = 4 });
    defer trace.finish();
    var count: u64 = 0;
    while (!trace.failed and count < 1000) : (count += 1) _ = trace.record(.{ .kind = .completion });
    try std.testing.expect(trace.failed);
    try std.testing.expectEqual(@as(usize, 1), trace.recorder.used);
    try std.testing.expectEqual(count, trace.recorder.records()[0].sequence);
    try std.testing.expectEqual(count - 1, trace.recorder.consumed);
    try std.testing.expectEqual(@as(u64, 0), trace.stream.?.ring.ack_end);
    try std.testing.expectEqual(@as(u64, 1), streaming.get(trace.stream.?.mem, 32));
    const end = trace.stream.?.ring.published;
    var retained: [65536]u8 = undefined;
    @memcpy(&retained, trace.stream.?.ring.storage);
    _ = trace.record(.{ .kind = .worker_stopped });
    try std.testing.expectEqual(@as(u64, 1), trace.recorder.dropped);
    try std.testing.expectEqual(end, trace.stream.?.ring.published);
    try std.testing.expectEqualSlices(u8, &retained, trace.stream.?.ring.storage);
    trace.finish();
    trace.finish();
    try std.testing.expect(trace.failed);
    try std.testing.expect(trace.stream == null);
    try std.testing.expectEqual(@as(usize, 0), trace.mem.len);
    try std.testing.expectEqual(@as(usize, 0), trace.cancels.storage.len);
}

test "stream Trace missing provenance recorder faults and health encoding fail closed" {
    if (@import("builtin").os.tag != .linux or @import("builtin").cpu.arch != .x86_64) return error.SkipZigTest;
    for (0..6) |case| {
        var fixture = try StreamFixture.init();
        defer fixture.deinit();
        var trace = try Trace.initStreaming(fixture.directory(), 3, 1, .{ .run_id = if (case == 0) null else @splat(7), .ring_bytes = 65536, .pool_capacity = 32, .buffer_capacity = 64, .slots = 4 });
        defer trace.finish();
        const before = trace.stream.?.ring.published;
        switch (case) {
            0 => {
                try std.testing.expect(trace.recorder.run_id == null);
                try std.testing.expectEqual(@as(u64, 0), before);
                _ = trace.record(.{ .kind = .worker_ready });
            },
            1 => {
                _ = trace.recorder.record(null, .{ .kind = .worker_ready });
                const stats = @import("metrics.zig").Stats{};
                trace.health(&stats, .loop_entry, null);
            },
            2 => {
                trace.recorder.attempted = std.math.maxInt(u64);
                try std.testing.expectEqual(@as(?u64, null), trace.record(.{ .kind = .worker_ready }));
                try std.testing.expect(trace.recorder.sequence_exhausted);
            },
            3 => {
                const stats = @import("metrics.zig").Stats{};
                const long: [2048]u8 = @splat('x');
                trace.health(&stats, .copy_error, &long);
                try std.testing.expectEqual(@as(u64, 0), trace.health_sequence);
            },
            4 => {
                const stats = @import("metrics.zig").Stats{};
                trace.healthAt(&stats, .loop_entry, null, null);
            },
            else => {
                trace.recorder.attempted = std.math.maxInt(u64);
                try std.testing.expectEqual(@as(?Trace.CancelSubmission, null), trace.cancelSubmitted(.{ .kind = .cancel_submitted, .target_user_data = 123 }, 13));
                try std.testing.expect(trace.recorder.sequence_exhausted);
            },
        }
        try std.testing.expect(trace.failed);
        try std.testing.expectEqual(before, trace.stream.?.ring.published);
        try std.testing.expect(streaming.get(trace.stream.?.mem, 32) & (if (case == 3) @as(u64, 1) else @as(u64, 2)) != 0);
        trace.finish();
        trace.finish();
        try std.testing.expect(trace.failed);
        try std.testing.expect(trace.stream == null);
    }
}

test "startup provenance exports one exclusive sidecar with independent memlock readback" {
    if (@import("builtin").os.tag != .linux or !enabled) return error.SkipZigTest;
    var path: [256]u8 = undefined;
    const directory = try std.fmt.bufPrintZ(&path, "/tmp/zl4-process-test-{d}-{d}", .{ linux.getpid(), nowNs().? });
    if (linux.errno(linux.mkdir(directory, 0o700)) != .SUCCESS) return error.TestDirectoryFailed;
    defer _ = linux.rmdir(directory);
    var file_path: [512]u8 = undefined;
    const artifact = try std.fmt.bufPrintZ(&file_path, "{s}/process.json", .{directory});
    defer _ = linux.unlink(artifact);
    // This fixture performs the same soft-to-hard raise as startup, then
    // restores the previous soft limit. It is Linux-only, not a load test.
    var previous: linux.rlimit = undefined;
    if (linux.errno(linux.getrlimit(.MEMLOCK, &previous)) != .SUCCESS) return error.SkipZigTest;
    defer _ = linux.setrlimit(.MEMLOCK, &previous);
    const p = observeStartup();
    try std.testing.expect(p.memlock.before.begin_ns != null);
    try std.testing.expect(p.memlock.after.begin_ns != null);
    try std.testing.expect(p.memlock.before.end_ns.? <= p.memlock.after.begin_ns.?);
    try std.testing.expect(p.run_id != null or p.run_id_errno != null or p.run_id_error != null);
    try writeProcess(directory, p);
    try std.testing.expectError(error.ProvenanceOpenFailed, writeProcess(directory, p));
    const fd_rc = linux.openat(linux.AT.FDCWD, artifact, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return error.TestReadFailed;
    const fd: i32 = @intCast(fd_rc);
    defer sys.closeFd(fd);
    var bytes: [16384]u8 = undefined;
    const n = linux.read(fd, &bytes, bytes.len);
    if (linux.errno(n) != .SUCCESS) return error.TestReadFailed;
    const parsed = try std.json.parseFromSlice(evidence.ProcessProvenance, std.testing.allocator, bytes[0..n], .{});
    defer parsed.deinit();
    try std.testing.expectEqualDeep(p, parsed.value);
}

test "creator snapshot observes the accessing thread and retains its namespace handle" {
    if (@import("builtin").os.tag != .linux or @import("build_options").evidence_events == 0) return error.SkipZigTest;
    var captured = captureSnapshot(9, 0, .setup);
    defer captured.close();
    const s = captured.snapshot;
    try std.testing.expectEqual(@as(?u32, @intCast(linux.gettid())), s.tid.value);
    try std.testing.expect(s.begin_ns != null);
    try std.testing.expect(s.status.uid.value != null or s.status.open.errno != null or s.status.read.errno != null or s.status.uid.error_name != null);
    try std.testing.expect(s.limits.value != null or s.limits.errno != null);
    if (captured.namespace_fd >= 0) {
        try std.testing.expectEqual(@as(?i32, captured.namespace_fd), s.namespace.open.value);
        const rc = linux.ioctl(captured.namespace_fd, 0xb703, 0);
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        try std.testing.expectEqual(@as(usize, 0x10000000), rc);
    }
}

test "trace exports JSONL to a new artifact and refuses to overwrite an attempt" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var path: [256]u8 = undefined;
    const directory = try std.fmt.bufPrintZ(&path, "/tmp/zl4-evidence-test-{d}-{d}", .{ linux.getpid(), nowNs().? });
    if (linux.errno(linux.mkdir(directory, 0o700)) != .SUCCESS) return error.TestDirectoryFailed;
    defer _ = linux.rmdir(directory);
    var artifact_path: [512]u8 = undefined;
    const artifact = try std.fmt.bufPrintZ(&artifact_path, "{s}/worker-3.jsonl", .{directory});
    defer _ = linux.unlink(artifact);
    var live_path: [512]u8 = undefined;
    const live_artifact = try std.fmt.bufPrintZ(&live_path, "{s}/worker-3.live", .{directory});
    defer _ = linux.unlink(live_artifact);

    var trace = try Trace.init(directory, 3, 2);
    defer trace.finish();
    try std.testing.expectError(error.EvidenceOpenFailed, Trace.init(directory, 3, 2));
    const stats = @import("metrics.zig").Stats{};
    trace.health(&stats, .loop_entry, null);
    trace.health(&stats, .wait_enter, null); // default zero publishes every phase
    try std.testing.expectEqual(@as(u64, 2), trace.health_sequence);
    try std.testing.expect(trace.health_last_ns != null);
    try std.testing.expectEqual(@as(u64, 1), live.get(trace.journal.mem, 8));
    var live_cursor: usize = live.header_size;
    const header_json = (try live.nextFrame(trace.journal.mem, &live_cursor, trace.journal.end)).?;
    try std.testing.expect(std.mem.indexOf(u8, header_json, "\"version\":1") != null);
    const health_json = (try live.nextFrame(trace.journal.mem, &live_cursor, trace.journal.end)).?;
    try std.testing.expect(std.mem.indexOf(u8, health_json, "\"version\":2") != null);
    _ = trace.record(.{ .kind = .worker_ready });
    _ = trace.record(.{ .kind = .worker_stopped });
    trace.finish();
    try std.testing.expect(!trace.failed);

    const rc = linux.openat(linux.AT.FDCWD, artifact, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return error.TestReadFailed;
    const fd: sys.fd_t = @intCast(rc);
    defer sys.closeFd(fd);
    var output: [8192]u8 = undefined;
    var used: usize = 0;
    while (used < output.len) {
        const n = linux.read(fd, output[used..].ptr, output.len - used);
        if (linux.errno(n) == .INTR) continue;
        if (linux.errno(n) != .SUCCESS) return error.TestReadFailed;
        if (n == 0) break;
        used += n;
    }
    var lines = std.mem.tokenizeScalar(u8, output[0..used], '\n');
    _ = lines.next().?;
    const Row = struct { kind: []const u8, record: evidence.Record };
    const row = try std.json.parseFromSlice(Row, std.testing.allocator, lines.next().?, .{});
    defer row.deinit();
    try std.testing.expectEqual(@as(u32, 3), row.value.record.worker);
    try std.testing.expectEqual(evidence.Kind.worker_ready, row.value.record.event.kind);
    _ = lines.next().?;
    const End = struct { kind: []const u8, summary: evidence.Summary };
    const end = try std.json.parseFromSlice(End, std.testing.allocator, lines.next().?, .{});
    defer end.deinit();
    try std.testing.expectEqualStrings("summary", end.value.kind);
    try std.testing.expectEqual(@as(usize, 2), end.value.summary.recorded);
    try std.testing.expect(end.value.summary.loss_free);
    try std.testing.expectEqual(@as(?[]const u8, null), lines.next());
}

test "live Trace flags clock failure and recorder overflow without duplicating retained records" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var mem: [8192]u8 align(sys.page_size) = @splat(0);
    var storage: [1]evidence.Record = undefined;
    // Borrowed memory fixture: fd is only the publication-enabled sentinel;
    // never call finish/close on this non-owning Trace.
    var trace = Trace{ .recorder = evidence.Recorder.init(1, &storage), .journal = .{ .mem = &mem, .fd = 0 } };
    _ = trace.recorder.record(null, .{ .kind = .worker_ready });
    trace.publishRetained();
    const first_end = trace.journal.end;
    trace.publishRetained();
    try std.testing.expectEqual(first_end, trace.journal.end);
    try std.testing.expectEqual(@as(u64, 2), live.get(&mem, 32));
    _ = trace.record(.{ .kind = .worker_stopped });
    try std.testing.expectEqual(@as(u64, 1), trace.recorder.dropped);
    try std.testing.expectEqual(first_end, trace.journal.end);
    var cursor: usize = live.header_size;
    _ = try live.nextFrame(&mem, &cursor, first_end);
    const json = (try live.nextFrame(&mem, &cursor, first_end)).?;
    const row = try std.json.parseFromSlice(struct { kind: []const u8, record: evidence.Record }, std.testing.allocator, json, .{});
    defer row.deinit();
    try std.testing.expectEqual(@as(?u64, null), row.value.record.monotonic_ns);
}

test "live Trace pending record and setup survive owning child SIGKILL without release" {
    if (@import("builtin").os.tag != .linux or !enabled) return error.SkipZigTest;
    var path: [256]u8 = undefined;
    const directory = try std.fmt.bufPrintZ(&path, "/tmp/zl4-live-test-{d}-{d}", .{ linux.getpid(), nowNs().? });
    if (linux.errno(linux.mkdir(directory, 0o700)) != .SUCCESS) return error.TestDirectoryFailed;
    defer _ = linux.rmdir(directory);
    var live_path: [512]u8 = undefined;
    const artifact = try std.fmt.bufPrintZ(&live_path, "{s}/worker-7.live", .{directory});
    defer _ = linux.unlink(artifact);
    var exit_path: [512]u8 = undefined;
    const exit_artifact = try std.fmt.bufPrintZ(&exit_path, "{s}/worker-7.jsonl", .{directory});
    defer _ = linux.unlink(exit_artifact);
    var pipe: [2]i32 = undefined;
    if (linux.errno(linux.pipe2(&pipe, .{ .CLOEXEC = true })) != .SUCCESS) return error.TestPipeFailed;
    defer sys.closeFd(pipe[0]);
    const child = linux.fork(); // Zig 0.16 Linux syscall wrapper, not std.posix.fork
    if (linux.errno(child) != .SUCCESS) {
        sys.closeFd(pipe[1]);
        return error.TestForkFailed;
    }
    const run_id: evidence.RunId = @splat(0x47);
    if (child == 0) {
        sys.closeFd(pipe[0]);
        var trace = Trace.init(directory, 7, 8) catch linux.exit_group(101);
        trace.recorder.run_id = run_id; // same ordering as actual Worker.init
        var captured = captureSnapshot(7, 0, .setup);
        defer captured.close();
        trace.snapshots[0] = captured.snapshot;
        _ = trace.record(.{ .kind = .ring_setup_attempt, .snapshot_id = 0 });
        _ = trace.record(.{ .kind = .worker_ready });
        const submitted = trace.cancelSubmitted(.{ .kind = .cancel_submitted, .target_user_data = 123 }, 13).?;
        _ = trace.cancelCompleted(submitted.token, -2, 0);
        _ = trace.record(.{ .kind = .send_state_settled, .connection = 19, .generation = 37, .direction = 1, .slot = 3, .zc_pending = 8, .zc_failed = 0, .zc_pin = 8, .buffer_id = 4, .partial_prefix_bytes = 32, .refs = 2 });
        if (trace.failed) linux.exit_group(102);
        if (linux.write(pipe[1], "R", 1) != 1) linux.exit_group(103);
        // No finish, no collector write/fsync by this child after publication.
        while (true) {
            const delay = linux.timespec{ .sec = 60, .nsec = 0 };
            _ = linux.nanosleep(&delay, null);
        }
    }
    sys.closeFd(pipe[1]);
    const pid: linux.pid_t = @intCast(child);
    var reaped = false;
    defer if (!reaped) {
        _ = linux.kill(pid, .KILL);
        var status: u32 = undefined;
        _ = linux.waitpid(pid, &status, 0);
    };
    var polls = [_]linux.pollfd{.{ .fd = pipe[0], .events = linux.POLL.IN, .revents = 0 }};
    const ready = linux.poll(&polls, 1, 5000);
    try std.testing.expect(linux.errno(ready) == .SUCCESS and ready > 0);
    var byte: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), linux.read(pipe[0], &byte, 1));
    try std.testing.expectEqual(@as(u8, 'R'), byte[0]);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.kill(pid, .KILL)));
    var status: u32 = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.waitpid(pid, &status, 0)));
    reaped = true;
    try std.testing.expectEqual(@as(u32, @intFromEnum(linux.SIG.KILL)), status & 0x7f);
    const rc = linux.openat(linux.AT.FDCWD, artifact, .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    const fd: i32 = @intCast(rc);
    defer sys.closeFd(fd);
    // External owner can now fsync the surviving file. This is SIGKILL/page-
    // cache survival, not a power-loss or actual kernel notification fixture.
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fsync(fd)));
    var bytes: [32768]u8 = undefined;
    const n = linux.read(fd, &bytes, bytes.len);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(n));
    try std.testing.expectEqualStrings("ZL4LIVE1", bytes[0..8]);
    try std.testing.expectEqual(@as(u64, 0), live.get(&bytes, 32));
    const end: usize = @intCast(live.get(&bytes, 24));
    var cursor: usize = live.header_size;
    const Header = struct { kind: []const u8, schema: []const u8, version: u32, run_id: ?evidence.RunId, worker: u32, pid: u32, tid: u32, capacity: usize, clock: []const u8 };
    const header = try std.json.parseFromSlice(Header, std.testing.allocator, (try live.nextFrame(bytes[0..n], &cursor, end)).?, .{});
    defer header.deinit();
    try std.testing.expectEqualDeep(@as(?evidence.RunId, run_id), header.value.run_id);
    try std.testing.expectEqual(@as(u32, @intCast(pid)), header.value.pid);
    try std.testing.expectEqual(header.value.pid, header.value.tid);
    const snapshot = try std.json.parseFromSlice(struct { kind: []const u8, snapshot: evidence.Snapshot }, std.testing.allocator, (try live.nextFrame(bytes[0..n], &cursor, end)).?, .{});
    defer snapshot.deinit();
    try std.testing.expectEqualStrings("snapshot", snapshot.value.kind);
    try std.testing.expectEqual(@as(?u32, @intCast(pid)), snapshot.value.snapshot.tid.value);
    var sequence: u64 = 1;
    var last: ?evidence.Record = null;
    while (try live.nextFrame(bytes[0..n], &cursor, end)) |json| {
        const row = try std.json.parseFromSlice(struct { kind: []const u8, record: evidence.Record }, std.testing.allocator, json, .{});
        defer row.deinit();
        try std.testing.expectEqualStrings("event", row.value.kind);
        try std.testing.expectEqual(sequence, row.value.record.sequence);
        try std.testing.expect(row.value.record.monotonic_ns != null);
        if (sequence == 1) try std.testing.expectEqual(@as(?u8, 0), row.value.record.event.snapshot_id);
        if (sequence == 4) {
            try std.testing.expectEqual(evidence.Kind.cancel_completed, row.value.record.event.kind);
            try std.testing.expectEqual(@as(?u64, 123), row.value.record.event.target_user_data);
        }
        last = row.value.record;
        sequence += 1;
    }
    try std.testing.expectEqual(@as(u64, 6), sequence);
    const pending = last.?.event;
    try std.testing.expectEqual(evidence.Kind.send_state_settled, pending.kind);
    try std.testing.expectEqual(@as(?u32, 19), pending.connection);
    try std.testing.expectEqual(@as(?u16, 37), pending.generation);
    try std.testing.expectEqual(@as(?u1, 1), pending.direction);
    try std.testing.expectEqual(@as(?u8, 3), pending.slot);
    try std.testing.expectEqual(@as(?u8, 8), pending.zc_pending);
    try std.testing.expectEqual(@as(?u8, 8), pending.zc_pin);
    try std.testing.expectEqual(@as(u64, 0), live.get(&bytes, end));
}

test "proxy health cadence sustained burst retains boundaries errors wait state and clocks" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var mem: [32768]u8 align(sys.page_size) = @splat(0);
    var trace = Trace{ .journal = .{ .mem = &mem, .fd = 0 }, .health_period_ns = 1_000_000 };
    var stats = @import("metrics.zig").Stats{};
    trace.healthAt(&stats, .loop_entry, null, 0);
    for (1..1_000_000) |ns| trace.healthAt(&stats, .iteration_end, null, ns);
    try std.testing.expectEqual(@as(u64, 1), trace.health_sequence);
    try std.testing.expectEqual(@as(u64, 999_999), trace.health_suppressed);
    trace.healthAt(&stats, .wait_enter, null, 999_999);
    try std.testing.expect(trace.health_waiting);
    trace.healthAt(&stats, .wait_return, null, 1_000_000);
    try std.testing.expect(!trace.health_waiting);
    try std.testing.expectEqual(@as(u64, 2), trace.health_sequence);
    stats.io_errors.add(1);
    trace.healthAt(&stats, .iteration_end, null, 1_000_001);
    try std.testing.expectEqual(@as(u64, 3), trace.health_sequence);
    inline for (.{ Trace.HealthPhase.wait_error, .copy_error, .ring_unusable, .submit_error, .loop_exit, .worker_stopped, .worker_init_failed }) |phase| {
        const before = trace.health_sequence;
        trace.healthAt(&stats, phase, null, 1_000_002);
        try std.testing.expectEqual(before + 1, trace.health_sequence);
    }
    trace.healthAt(&stats, .iteration_end, "ObservedError", 1_000_003);
    try std.testing.expectEqual(@as(u64, 11), trace.health_sequence);
    try std.testing.expectEqual(@as(u64, 0), live.get(&mem, 32));
    var cursor: usize = live.header_size;
    _ = try live.nextFrame(&mem, &cursor, trace.journal.end); // real header
    var count: u64 = 0;
    while (try live.nextFrame(&mem, &cursor, trace.journal.end)) |json| {
        try std.testing.expect(json.len <= live.health_payload_bytes);
        const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, json, .{});
        defer parsed.deinit();
        const row = parsed.value.object;
        count += 1;
        try std.testing.expectEqual(@as(i64, 2), row.get("version").?.integer);
        try std.testing.expectEqual(@as(i64, 1_000_000), row.get("period_ns").?.integer);
        try std.testing.expectEqual(count, @as(u64, @intCast(row.get("sequence").?.integer)));
        if (count == 2) {
            try std.testing.expectEqual(@as(i64, 1_000_000), row.get("suppressed").?.integer);
            try std.testing.expect(!row.get("waiting").?.bool);
        }
    }
    try std.testing.expectEqual(trace.health_sequence, count);
    trace.healthAt(&stats, .iteration_end, null, 1_000_100); // suppressed observation
    trace.healthAt(&stats, .iteration_end, null, 1_000_099); // newer than published, but regressing
    try std.testing.expectEqual(count + 1, trace.health_sequence);
    try std.testing.expectEqual(@as(u64, 2), live.get(&mem, 32));
    try std.testing.expect(trace.failed);
    trace.healthAt(&stats, .iteration_end, null, null);
    try std.testing.expectEqual(count + 2, trace.health_sequence);
    trace.healthAt(&stats, .iteration_end, null, 1_000_098);
    try std.testing.expectEqual(count + 3, trace.health_sequence);
    trace.health_suppressed = std.math.maxInt(u64);
    trace.healthAt(&stats, .iteration_end, null, 1_000_099);
    try std.testing.expectEqual(@as(u64, 3), live.get(&mem, 32));
}

test "proxy health mapped journal covers a synthetic ten second row without overflow" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    // Controlled timestamps measure representation cost only, not contract
    // load, responsiveness deadlines, or retained A6 lifecycle history.
    var path: [256]u8 = undefined;
    const directory = try std.fmt.bufPrintZ(&path, "/tmp/zl4-health-row-{d}-{d}", .{ linux.getpid(), nowNs().? });
    if (linux.errno(linux.mkdir(directory, 0o700)) != .SUCCESS) return error.TestDirectoryFailed;
    defer _ = linux.rmdir(directory);
    var exit_path: [512]u8 = undefined;
    const exit_artifact = try std.fmt.bufPrintZ(&exit_path, "{s}/worker-0.jsonl", .{directory});
    defer _ = linux.unlink(exit_artifact);
    var live_path: [512]u8 = undefined;
    const live_artifact = try std.fmt.bufPrintZ(&live_path, "{s}/worker-0.live", .{directory});
    defer _ = linux.unlink(live_artifact);
    var trace = try Trace.init(directory, 0, 65536);
    defer trace.finish();
    const run_id: evidence.RunId = @splat(0x51);
    trace.recorder.run_id = run_id;
    const period: u64 = 1_000_000;
    const span: u64 = 10_000_000_000;
    const step: u64 = 5_000;
    trace.health_period_ns = period;
    const stats = @import("metrics.zig").Stats{};
    for (0..span / step) |tick| trace.healthAt(&stats, .iteration_end, null, @as(u64, @intCast(tick)) * step);
    trace.healthAt(&stats, .iteration_end, null, span);
    const expected = span / period + 1;
    try std.testing.expectEqual(expected, trace.health_sequence);
    try std.testing.expectEqual(span / step + 1 - expected, trace.health_suppressed);
    try std.testing.expectEqual(@as(u64, 0), trace.recorder.attempted);
    try std.testing.expectEqual(@as(usize, 0), trace.recorder.used);
    try std.testing.expect(!trace.failed);
    const mem = trace.journal.mem;
    const end = trace.journal.end;
    try std.testing.expectEqualStrings("ZL4LIVE1", mem[0..8]);
    try std.testing.expectEqual(@as(u64, 1), live.get(mem, 8));
    try std.testing.expectEqual(mem.len, live.get(mem, 16));
    try std.testing.expectEqual(end, live.get(mem, 24));
    try std.testing.expectEqual(@as(u64, 0), live.get(mem, 32));
    try std.testing.expect(end <= mem.len and end % 8 == 0);
    var cursor: usize = live.header_size;
    const Header = struct { kind: []const u8, schema: []const u8, version: u32, run_id: ?evidence.RunId, worker: u32, pid: u32, tid: u32, capacity: usize, clock: []const u8 };
    const header = try std.json.parseFromSlice(Header, std.testing.allocator, (try live.nextFrame(mem, &cursor, end)).?, .{});
    defer header.deinit();
    try std.testing.expectEqualStrings("header", header.value.kind);
    try std.testing.expectEqual(@as(u32, 1), header.value.version);
    try std.testing.expectEqual(@as(usize, 65536), header.value.capacity);
    try std.testing.expectEqualDeep(@as(?evidence.RunId, run_id), header.value.run_id);
    const health_begin = cursor;
    var count: u64 = 0;
    var last_ns: u64 = 0;
    while (try live.nextFrame(mem, &cursor, end)) |json| {
        try std.testing.expect(json.len <= live.health_payload_bytes);
        const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, json, .{});
        defer parsed.deinit();
        const row = parsed.value.object;
        const ns: u64 = @intCast(row.get("monotonic_ns").?.integer);
        try std.testing.expectEqualStrings("health", row.get("kind").?.string);
        try std.testing.expectEqual(@as(i64, 2), row.get("version").?.integer);
        try std.testing.expectEqual(period, @as(u64, @intCast(row.get("period_ns").?.integer)));
        try std.testing.expectEqual(count + 1, @as(u64, @intCast(row.get("sequence").?.integer)));
        try std.testing.expectEqual(@as(i64, 0), row.get("record_sequence").?.integer);
        try std.testing.expect(!row.get("waiting").?.bool);
        try std.testing.expectEqual(count * period, ns); // first and all regular endpoints
        try std.testing.expect(ns >= last_ns and ns - last_ns <= period);
        try std.testing.expectEqual(count * (period / step - 1), @as(u64, @intCast(row.get("suppressed").?.integer)));
        last_ns = ns;
        count += 1;
    }
    try std.testing.expectEqual(expected, count);
    try std.testing.expectEqual(span, last_ns);
    try std.testing.expectEqual(end, cursor);
    try std.testing.expect(end - health_begin <= mem.len / 2);
    try std.testing.expect(end <= mem.len / 2); // header overhead also fits
    trace.finish(); // normal artifact export and actual mapping/fd cleanup
    try std.testing.expect(!trace.failed);
}

test "proxy health oversize is sticky and never advances publication sequence" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var mem: [8192]u8 align(sys.page_size) = @splat(0);
    var trace = Trace{ .journal = .{ .mem = &mem, .fd = 0 } };
    const stats = @import("metrics.zig").Stats{};
    trace.healthAt(&stats, .loop_entry, null, 1);
    const end = trace.journal.end;
    const long: [live.health_payload_bytes]u8 = @splat('x');
    trace.healthAt(&stats, .copy_error, &long, 2);
    try std.testing.expect(trace.failed);
    try std.testing.expectEqual(@as(u64, 1), live.get(&mem, 32));
    try std.testing.expectEqual(@as(u64, 1), trace.health_sequence);
    try std.testing.expectEqual(end, trace.journal.end);
}

pub fn nowNs() ?u64 {
    var ts: linux.timespec = undefined;
    if (linux.errno(linux.clock_gettime(.MONOTONIC, &ts)) != .SUCCESS or ts.sec < 0 or ts.nsec < 0 or ts.nsec >= 1_000_000_000) return null;
    const seconds = std.math.mul(u64, @intCast(ts.sec), 1_000_000_000) catch return null;
    return std.math.add(u64, seconds, @intCast(ts.nsec)) catch null;
}

/// Unlike diagnostic logging, evidence writes must propagate short-write and
/// disk errors. std.Io handles formatting; this adapter only drains to the fd.
const FileWriter = struct {
    fd: sys.fd_t,
    writer: std.Io.Writer,

    fn writeAll(self: *FileWriter, bytes: []const u8) std.Io.Writer.Error!void {
        var offset: usize = 0;
        while (offset < bytes.len) {
            const rc = linux.write(self.fd, bytes.ptr + offset, bytes.len - offset);
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    if (rc == 0) return error.WriteFailed;
                    offset += rc;
                },
                .INTR => continue,
                else => return error.WriteFailed,
            }
        }
    }

    fn drain(writer: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *FileWriter = @fieldParentPtr("writer", writer);
        try self.writeAll(writer.buffered());
        writer.end = 0;
        var written: usize = 0;
        for (data[0 .. data.len - 1]) |bytes| {
            try self.writeAll(bytes);
            written += bytes.len;
        }
        const pattern = data[data.len - 1];
        for (0..splat) |_| {
            try self.writeAll(pattern);
            written += pattern.len;
        }
        return written;
    }
};
