//! Portable RR request accounting. Times and CPU observations come from the caller.
//! `latency_ns` is exact for observed terminal results and a lower bound for
//! outstanding requests. `measurement_ns` is the separately clipped projection.
//! Deadline flags describe only the request budget, not the severe-sample gate
//! or an attributed product verdict. A Request has one owner and is not copied.
const std = @import("std");
pub const payload = @import("request_payload.zig");

pub const Status = enum { completed, failed, outstanding };
/// `payload_mismatch` and `excess` exist only in verified (version 3) output.
/// A transport EOF keeps its `peer_eof` identity; `integrity` says whether it
/// truncated a verified response.
pub const FailureKind = enum { none, read, write, peer_eof, write_zero, epoll, payload_mismatch, excess };
pub const Failure = struct { kind: FailureKind = .none, code: i32 = 0 };

/// `unverified` is the only value version 2 can carry: unarmed output never
/// implies verification. In armed output a `completed` request is always
/// `verified`; every other outcome names how far verification got.
pub const Integrity = enum { unverified, verified, mismatch, excess, truncated, incomplete };

/// Byte progress observed by the caller at the terminal outcome. Absent
/// mismatch details remain absent, never a zero-valued observation.
pub const Progress = struct {
    sent: u64 = 0,
    received: u64 = 0,
    verified: u64 = 0,
    excess: u64 = 0,
    mismatch: ?payload.Mismatch = null,
};

pub const Request = struct {
    active: bool = false,
    id: u64 = 0,
    connection: u32 = 0,
    first: bool = false,
    start_ns: u64 = 0,
    deadline_ns: u64 = 0,
    cpu: i32 = -1,
    /// Wire identity in armed mode; the caller sets both after `begin`.
    generation: u64 = 0,
    sequence: u64 = 0,
};

pub const Record = struct {
    id: u64,
    connection: u32,
    first: bool,
    status: Status,
    generation: u64 = 0,
    sequence: u64 = 0,
    integrity: Integrity = .unverified,
    progress: Progress = .{},
    start_ns: u64,
    complete_ns: u64,
    observed_ns: u64,
    latency_ns: u64,
    measurement_ns: u64,
    request_deadline_ns: u64,
    deadline_reached: bool,
    deadline_violation: bool,
    clipped: bool,
    outstanding: bool,
    failure: Failure,
    // -1 means unavailable. Equal endpoints do not establish health or affinity.
    generator_cpu_start: i32,
    generator_cpu_end: i32,
};

pub const Setup = struct {
    attempted: u64 = 0,
    ready: u64 = 0,
    failed: u64 = 0,
    outstanding: u64 = 0,
};

pub fn budgetNs(size: usize) !u64 {
    return switch (size) {
        64 => 100_000_000,
        16 * 1024, 32 * 1024, 64 * 1024, 128 * 1024 => 2_000_000_000,
        else => error.UnsupportedEvidenceShape,
    };
}

/// Armed payload verification. The run identifier is the wire seed of this
/// generator invocation, not the manifest's canonical run/attempt key.
pub const Verify = struct { run_id: payload.RunId };

pub const Trace = struct {
    rows: []Record,
    size: usize,
    run_cutoff_ns: u64,
    generator: u32 = 0,
    backend: u32 = 0,
    verify: ?Verify = null,
    used: usize = 0,
    dropped: u64 = 0,
    started: u64 = 0,
    active: u64 = 0,
    completed: u64 = 0,
    failed: u64 = 0,
    outstanding: u64 = 0,
    deadline_incomplete: u64 = 0,
    mismatches: u64 = 0,
    truncated: u64 = 0,
    excess: u64 = 0,

    pub fn enabled(self: *const Trace) bool {
        return self.rows.len != 0;
    }

    pub fn armed(self: *const Trace) bool {
        return self.enabled() and self.verify != null;
    }

    /// Version 2 is unarmed output; version 3 is armed. A reader must never
    /// infer verification from version 2.
    pub fn version(self: *const Trace) u8 {
        return if (self.armed()) 3 else 2;
    }

    pub fn integrityFailures(self: *const Trace) u64 {
        return self.mismatches + self.truncated + self.excess;
    }

    /// A steady request begins immediately after prior completion accounting,
    /// before waiting for writable readiness. A rejected start creates no ID.
    pub fn begin(self: *Trace, request: *Request, connection: u32, first: bool, at: u64, cpu: i32) !bool {
        if (!self.enabled()) return false;
        if (request.active) return error.ActiveRequest;
        if (at >= self.run_cutoff_ns) return false;
        const deadline = try std.math.add(u64, at, try budgetNs(self.size));
        const id = try std.math.add(u64, self.started, 1);
        const active = try std.math.add(u64, self.active, 1);
        request.* = .{ .active = true, .id = id, .connection = connection, .first = first, .start_ns = at, .deadline_ns = deadline, .cpu = cpu };
        self.started = id;
        self.active = active;
        return true;
    }

    /// Stop admission at the cutoff, but observe every admitted request through
    /// completion, failure, or its own deadline. Disabled RR has no drain phase.
    pub fn shouldContinue(self: *const Trace, at: u64) bool {
        return at < self.run_cutoff_ns or (self.enabled() and self.active != 0);
    }

    /// Called after servicing ready events so an observed late terminal result
    /// is not replaced by a fabricated timeout. Actual observation time survives.
    pub fn expire(self: *Trace, request: *Request, at: u64, cpu: i32) !bool {
        if (!self.enabled() or !request.active) return false;
        if (at < request.start_ns) return error.ClockWentBackwards;
        if (at < request.deadline_ns) return false;
        try self.finish(request, .outstanding, at, cpu, .{});
        return true;
    }

    pub fn finish(self: *Trace, request: *Request, status: Status, at: u64, cpu: i32, failure: Failure) !void {
        return self.finishObserved(request, status, at, cpu, failure, .{});
    }

    /// In armed mode a completion is admitted only with exactly one complete
    /// request written and the whole response verified; anything else is a
    /// caller defect, not a sample. Integrity is
    /// classified from status, failure kind and progress, never inferred from
    /// version 2 input.
    pub fn finishObserved(self: *Trace, request: *Request, status: Status, at: u64, cpu: i32, failure: Failure, progress: Progress) !void {
        if (!self.enabled()) return;
        if (!request.active) return error.NoActiveRequest;
        if (at < request.start_ns) return error.ClockWentBackwards;
        var integrity: Integrity = .unverified;
        if (self.armed()) {
            if (request.sequence == 0 or request.generation == 0) return error.MissingIdentity;
            integrity = switch (status) {
                .completed => blk: {
                    if (progress.sent != self.size or progress.verified != self.size or progress.mismatch != null or progress.excess != 0 or progress.received != self.size)
                        return error.UnverifiedCompletion;
                    break :blk .verified;
                },
                .failed => switch (failure.kind) {
                    .payload_mismatch => .mismatch,
                    .excess => .excess,
                    .peer_eof => .truncated,
                    else => .incomplete,
                },
                .outstanding => .incomplete,
            };
            if (integrity == .mismatch and progress.mismatch == null) return error.MissingMismatch;
            if (integrity == .excess and progress.excess == 0) return error.MissingExcess;
        } else if (failure.kind == .payload_mismatch or failure.kind == .excess) return error.UnarmedIntegrityFailure;
        const observed_status = status;
        const observed_at = at;
        const latency = observed_at - request.start_ns;
        const reached = observed_at >= request.deadline_ns;
        const outstanding = observed_status == .outstanding;
        const clipped = outstanding or (self.size != 64 and reached);
        // The 64-byte objective is that every exchange *completes* within
        // the budget, so a non-completed exchange violates it regardless of
        // when it stopped: a failure at 20 ms is a failure to complete, not
        // a pass earned by being early. Only a completed exchange gets to be
        // judged on its timing.
        const violation = if (self.size == 64)
            switch (observed_status) {
                .completed => observed_at > request.deadline_ns,
                .failed, .outstanding => true,
            }
        else
            reached;
        const row = Record{
            .id = request.id,
            .connection = request.connection,
            .first = request.first,
            .status = observed_status,
            .generation = request.generation,
            .sequence = request.sequence,
            .integrity = integrity,
            .progress = progress,
            .start_ns = request.start_ns,
            .complete_ns = if (observed_status == .completed) observed_at else 0,
            .observed_ns = observed_at,
            .latency_ns = latency,
            .measurement_ns = if (clipped) @min(latency, try budgetNs(self.size)) else latency,
            .request_deadline_ns = request.deadline_ns,
            .deadline_reached = reached,
            .deadline_violation = violation,
            .clipped = clipped,
            .outstanding = outstanding,
            .failure = failure,
            .generator_cpu_start = request.cpu,
            .generator_cpu_end = cpu,
        };
        const count = switch (observed_status) {
            .completed => &self.completed,
            .failed => &self.failed,
            .outstanding => &self.outstanding,
        };
        const next_count = try std.math.add(u64, count.*, 1);
        if (self.used == self.rows.len) {
            self.dropped = try std.math.add(u64, self.dropped, 1);
        } else {
            self.rows[self.used] = row;
            self.used += 1;
        }
        count.* = next_count;
        switch (integrity) {
            .mismatch => self.mismatches += 1,
            .truncated => self.truncated += 1,
            .excess => self.excess += 1,
            else => {},
        }
        if (outstanding and !reached) self.deadline_incomplete += 1;
        self.active -= 1;
        request.active = false;
    }

    /// A terminal footer certifies serialization, not product compliance.
    /// Drain completeness is derived from outcomes, never a caller's assertion.
    pub fn emit(self: *const Trace, writer: *std.Io.Writer, pid: u32, setup: Setup) !void {
        if (!self.enabled()) return;
        if (self.active != 0) return error.UnfinishedRequests;
        const setup_terminal = try std.math.add(u64, setup.ready, try std.math.add(u64, setup.failed, setup.outstanding));
        if (setup_terminal != setup.attempted) return error.UnreconciledSetup;
        try writer.print("rr-request-evidence version:{d} generator:{d} backend:{d} pid:{d} listed:{d} dropped:{d} size:{d} request-budget:{d} run-cutoff:{d} cpu-unknown:-1 first-start:handshake-readiness-observed deadline-policy:per-request generator-health:unobserved proxy-health:unobserved backend-health:unobserved collector-health:unobserved", .{
            self.version(), self.generator, self.backend, pid, self.used, self.dropped, self.size, try budgetNs(self.size), self.run_cutoff_ns,
        });
        if (self.verify) |verify| {
            var hex: [32]u8 = undefined;
            try writer.print(" verification-armed:1 payload-scheme:{s} payload-run-id:{s} completion-rule:full-response-byte-verified stream-completeness:not-claimed", .{
                payload.SCHEME, payload.formatRunId(verify.run_id, &hex),
            });
        }
        try writer.writeByte('\n');
        for (self.rows[0..self.used]) |row| {
            try writer.print("rr-request id:{d} generator:{d} backend:{d} conn:{d} first:{d} status:{s} start:{d} complete:{d} observed:{d} latency:{d} measurement:{d} request-deadline:{d} deadline-reached:{d} deadline-violation:{d} clipped:{d} outstanding:{d} latency-lower-bound:{d} error-kind:{s} error-code:{d} generator-cpu-start:{d} generator-cpu-end:{d} generator-health:unobserved proxy-health:unobserved backend-health:unobserved collector-health:unobserved", .{
                row.id,                                                       self.generator,                self.backend,                       row.connection,                       @intFromBool(row.first),
                if (row.status == .failed) "error" else @tagName(row.status), row.start_ns,                  row.complete_ns,                    row.observed_ns,                      row.latency_ns,
                row.measurement_ns,                                           row.request_deadline_ns,       @intFromBool(row.deadline_reached), @intFromBool(row.deadline_violation), @intFromBool(row.clipped),
                @intFromBool(row.outstanding),                                @intFromBool(row.outstanding), @tagName(row.failure.kind),         row.failure.code,                     row.generator_cpu_start,
                row.generator_cpu_end,
            });
            if (self.armed()) {
                try writer.print(" generation:{d} sequence:{d} sent:{d} received:{d} verified:{d} integrity:{s} excess-bytes:{d}", .{
                    row.generation, row.sequence, row.progress.sent, row.progress.received, row.progress.verified, @tagName(row.integrity), row.progress.excess,
                });
                if (row.progress.mismatch) |m| {
                    try writer.print(" mismatch-offset:{d} mismatch-expected:{d} mismatch-actual:{d}", .{ m.offset, m.expected, m.actual });
                } else try writer.writeAll(" mismatch:none");
            }
            try writer.writeByte('\n');
        }
        try writer.flush();
        try writer.print("rr-request-summary started:{d} recorded:{d} dropped:{d} completed:{d} failed:{d} outstanding:{d} active:{d} setup-attempted:{d} setup-ready:{d} setup-failed:{d} setup-outstanding:{d} loss-free:{d} deadline-incomplete:{d} deadline-drain:{s} generator-health:unobserved", .{
            self.started,    self.used,   self.dropped, self.completed,    self.failed,                     self.outstanding,         self.active,
            setup.attempted, setup.ready, setup.failed, setup.outstanding, @intFromBool(self.dropped == 0), self.deadline_incomplete, if (self.deadline_incomplete == 0) @as([]const u8, "complete") else "incomplete",
        });
        if (self.armed()) {
            try writer.print(" verification-armed:1 verified:{d} integrity-failures:{d} mismatch:{d} truncated:{d} excess:{d}", .{
                self.completed, self.integrityFailures(), self.mismatches, self.truncated, self.excess,
            });
        }
        try writer.writeByte('\n');
        try writer.flush();
    }
};

/// epoll_wait rounds to milliseconds. Never knowingly request a wait beyond
/// the nearest deadline; use nonblocking polling for the final sub-millisecond.
pub fn waitMillis(at: u64, wake_at: u64) i32 {
    return @intCast(@min((wake_at -| at) / 1_000_000, 200));
}

pub fn monotonicNs(sec: i64, nsec: i64) !u64 {
    if (sec < 0 or nsec < 0 or nsec >= 1_000_000_000) return error.InvalidClockValue;
    return std.math.add(u64, try std.math.mul(u64, @intCast(sec), 1_000_000_000), @intCast(nsec));
}

/// The sink supplies write(bytes) with Interrupted for a retryable interruption.
/// Used by the Linux adapter and deterministic short-write tests.
pub fn writeAll(sink: anytype, bytes: []const u8) !void {
    var off: usize = 0;
    while (off < bytes.len) {
        const n = sink.write(bytes[off..]) catch |err| switch (err) {
            error.Interrupted => continue,
            else => return err,
        };
        if (n == 0) return error.ZeroProgress;
        if (n > bytes.len - off) return error.InvalidWriteCount;
        off += n;
    }
}

test "admission cutoff drains an active request instead of clipping it early" {
    var rows: [1]Record = undefined;
    var trace = Trace{ .rows = &rows, .size = 64, .run_cutoff_ns = 1000 };
    var request = Request{};
    try std.testing.expect(try trace.begin(&request, 0, true, 999, -1));
    try std.testing.expect(trace.shouldContinue(1000));
    try std.testing.expect(!try trace.expire(&request, 1000, -1));
    try std.testing.expectEqual(@as(u64, 1), trace.active);
    try std.testing.expectEqual(@as(usize, 0), trace.used);
    try std.testing.expect(!try trace.expire(&request, 100_000_998, -1));
    try std.testing.expect(try trace.expire(&request, 100_000_999, -1));
    try std.testing.expectEqual(@as(u64, 100_000_000), rows[0].latency_ns);
    try std.testing.expect(rows[0].deadline_violation);
    try std.testing.expect(!trace.shouldContinue(100_000_999));
    try std.testing.expect(!try trace.expire(&request, 100_001_000, -1));
    try std.testing.expectEqual(@as(usize, 1), trace.used);
}

test "drain keeps independent deadlines and prefers observed terminal outcomes" {
    var rows: [3]Record = undefined;
    var trace = Trace{ .rows = &rows, .size = 16 * 1024, .run_cutoff_ns = 1000 };
    var requests = [_]Request{ .{}, .{}, .{} };
    for (&requests, 0..) |*request, i| {
        try std.testing.expect(try trace.begin(request, @intCast(i), i == 0, 100 + i * 100, -1));
    }
    // One epoll batch delivers two exact terminal outcomes after admission ends.
    try trace.finish(&requests[0], .completed, 2000, -1, .{});
    try trace.finish(&requests[1], .failed, 2_000_000_201, -1, .{ .kind = .read, .code = 104 });
    try std.testing.expect(!try trace.expire(&requests[0], 2_000_000_250, -1));
    try std.testing.expect(!try trace.expire(&requests[1], 2_000_000_250, -1));
    try std.testing.expect(!try trace.expire(&requests[2], 2_000_000_299, -1));
    try std.testing.expect(trace.shouldContinue(2_000_000_299));
    try std.testing.expect(try trace.expire(&requests[2], 2_000_000_350, -1));
    try std.testing.expectEqual(Status.completed, rows[0].status);
    try std.testing.expectEqual(@as(u64, 2000), rows[0].complete_ns);
    try std.testing.expectEqual(Status.failed, rows[1].status);
    try std.testing.expectEqual(@as(u64, 2_000_000_201), rows[1].observed_ns);
    try std.testing.expectEqual(@as(u64, 2_000_000_050), rows[2].latency_ns);
    try std.testing.expectEqual(@as(u64, 2_000_000_000), rows[2].measurement_ns);
    try std.testing.expectEqual(@as(u64, 0), trace.deadline_incomplete);
    try std.testing.expect(!trace.shouldContinue(2_000_000_350));
}

test "deadline waits do not oversleep intentionally or underflow when overdue" {
    try std.testing.expectEqual(@as(i32, 200), waitMillis(0, std.math.maxInt(u64)));
    try std.testing.expectEqual(@as(i32, 99), waitMillis(1, 100_000_000));
    try std.testing.expectEqual(@as(i32, 1), waitMillis(1, 1_000_001));
    try std.testing.expectEqual(@as(i32, 0), waitMillis(1, 1_000_000));
    try std.testing.expectEqual(@as(i32, 0), waitMillis(100, 100));
    try std.testing.expectEqual(@as(i32, 0), waitMillis(std.math.maxInt(u64), 1));
    var disabled = Trace{ .rows = &.{}, .size = 3, .run_cutoff_ns = 100, .active = 1 };
    var request = Request{ .active = true, .deadline_ns = 50 };
    try std.testing.expect(disabled.shouldContinue(99));
    try std.testing.expect(!disabled.shouldContinue(100));
    try std.testing.expect(!try disabled.expire(&request, 100, -1));
    try std.testing.expect(request.active);
}

test "drain footer cannot claim completeness after an early outstanding result" {
    for ([_]u64{ 1000, 100_000_001 }) |at| {
        var rows: [1]Record = undefined;
        var trace = Trace{ .rows = &rows, .size = 64, .run_cutoff_ns = 1000 };
        var request = Request{};
        try std.testing.expect(try trace.begin(&request, 0, true, 1, -1));
        try trace.finish(&request, .outstanding, at, -1, .{});
        var bytes: [4096]u8 = undefined;
        var writer = std.Io.Writer.fixed(&bytes);
        try trace.emit(&writer, 1, .{});
        const expected = if (at == 1000) "deadline-incomplete:1 deadline-drain:incomplete" else "deadline-incomplete:0 deadline-drain:complete";
        try std.testing.expect(std.mem.indexOf(u8, writer.buffered(), expected) != null);
    }
}

test "late exact completion and failure survive run cutoff" {
    for ([_]u64{ 150, 160 }) |at| {
        var rows: [2]Record = undefined;
        var trace = Trace{ .rows = &rows, .size = 64, .run_cutoff_ns = 150 };
        var completed = Request{};
        var failed = Request{};
        try std.testing.expect(try trace.begin(&completed, 1, true, 100, 2));
        try std.testing.expect(try trace.begin(&failed, 2, false, 149, -1));
        try trace.finish(&completed, .completed, at, 2, .{});
        try std.testing.expectEqual(Status.completed, rows[0].status);
        try std.testing.expectEqual(at, rows[0].complete_ns);
        try std.testing.expectEqual(at - 100, rows[0].latency_ns);
        try trace.finish(&failed, .failed, at, -1, .{ .kind = .read, .code = 104 });
        try std.testing.expectEqual(Status.failed, rows[1].status);
        try std.testing.expectEqual(at, rows[1].observed_ns);
        try std.testing.expectEqual(@as(i32, 104), rows[1].failure.code);
    }
}

test "64 byte completion boundary differs from outstanding deadline" {
    const budget = try budgetNs(64);
    for ([_]Status{ .completed, .failed, .outstanding }) |status| {
        for ([_]u64{ budget - 1, budget, budget + 1 }) |elapsed| {
            var rows: [1]Record = undefined;
            var trace = Trace{ .rows = &rows, .size = 64, .run_cutoff_ns = 10 * budget };
            var request = Request{};
            try std.testing.expect(try trace.begin(&request, 0, true, 0, -1));
            try trace.finish(&request, status, elapsed, -1, .{});
            try std.testing.expectEqual(elapsed >= budget, rows[0].deadline_reached);
            // Timing decides the verdict only for a completed exchange; any
            // other outcome failed to complete and so violates outright.
            try std.testing.expectEqual(if (status == .completed) elapsed > budget else true, rows[0].deadline_violation);
            try std.testing.expectEqual(status == .outstanding, rows[0].clipped);
            try std.testing.expectEqual(elapsed, rows[0].latency_ns);
        }
    }
}

test "an early 64 byte failure violates the completion objective" {
    const budget = try budgetNs(64);
    var rows: [1]Record = undefined;
    var trace = Trace{ .rows = &rows, .size = 64, .run_cutoff_ns = 10 * budget };
    var request = Request{};
    try std.testing.expect(try trace.begin(&request, 0, true, 0, -1));
    // Well inside the 100 ms budget, but it never completed.
    try trace.finish(&request, .failed, budget / 5, -1, .{ .kind = .read, .code = 104 });
    try std.testing.expect(!rows[0].deadline_reached);
    try std.testing.expect(rows[0].deadline_violation);
    try std.testing.expectEqual(@as(u64, 1), trace.failed);
}

test "contract sizes clip measurement at deadline but retain exact late results above u32" {
    for ([_]usize{ 16 * 1024, 32 * 1024, 64 * 1024, 128 * 1024 }) |size| {
        const budget = try budgetNs(size);
        try std.testing.expectEqual(@as(u64, 2_000_000_000), budget);
        for ([_]u64{ budget - 1, budget, 5_000_000_000 }) |elapsed| {
            for ([_]Status{ .completed, .failed }) |status| {
                var rows: [1]Record = undefined;
                var trace = Trace{ .rows = &rows, .size = size, .run_cutoff_ns = 150 };
                var request = Request{};
                try std.testing.expect(try trace.begin(&request, 3, false, 100, 2));
                try trace.finish(&request, status, 100 + elapsed, 2, .{ .kind = .read, .code = 104 });
                try std.testing.expectEqual(status, rows[0].status);
                try std.testing.expectEqual(elapsed, rows[0].latency_ns);
                try std.testing.expectEqual(100 + elapsed, rows[0].observed_ns);
                try std.testing.expectEqual(elapsed >= budget, rows[0].clipped);
                try std.testing.expectEqual(@min(elapsed, budget), rows[0].measurement_ns);
                try std.testing.expectEqual(elapsed >= budget, rows[0].deadline_violation);
                try std.testing.expectEqual(@as(i32, 104), rows[0].failure.code);
            }
        }
    }
    for ([_]usize{ 0, 1, 65, 4096, 256 * 1024 }) |size|
        try std.testing.expectError(error.UnsupportedEvidenceShape, budgetNs(size));
}

test "run cutoff rejects new requests without IDs and shutdown uses actual lower bound" {
    var rows: [2]Record = undefined;
    var trace = Trace{ .rows = &rows, .size = 64, .run_cutoff_ns = 150 };
    var request = Request{};
    try std.testing.expect(!try trace.begin(&request, 0, true, 150, -1));
    try std.testing.expect(!try trace.begin(&request, 0, true, 151, -1));
    try std.testing.expectEqual(@as(u64, 0), trace.started);
    try std.testing.expect(try trace.begin(&request, 0, true, 149, -1));
    try trace.finish(&request, .outstanding, 160, -1, .{});
    try std.testing.expectEqual(@as(u64, 11), rows[0].latency_ns);
    try std.testing.expectEqual(@as(u64, 160), rows[0].observed_ns);
    try std.testing.expectEqual(@as(u64, 100_000_149), rows[0].request_deadline_ns);
    try std.testing.expect(rows[0].outstanding);
    try std.testing.expect(!rows[0].deadline_reached);
    // Shutdown cut the observation short, so this exchange never completed
    // and counts as a violation; `deadline_incomplete` is what separately
    // records that the artifact stopped watching rather than timing out.
    try std.testing.expect(rows[0].deadline_violation);
    try std.testing.expectEqual(@as(u64, 1), trace.deadline_incomplete);
    try std.testing.expectEqual(@as(u64, 0), rows[0].complete_ns);
    try std.testing.expect(try trace.begin(&request, 1, true, 100, -1));
    try trace.finish(&request, .outstanding, 100_000_100, -1, .{});
    try std.testing.expect(rows[1].deadline_violation);
}

test "request lifecycle is unique and overflow does not lose terminal accounting" {
    var rows: [1]Record = undefined;
    var trace = Trace{ .rows = &rows, .size = 64, .run_cutoff_ns = 1000 };
    var request = Request{};
    try std.testing.expectError(error.NoActiveRequest, trace.finish(&request, .completed, 0, -1, .{}));
    try std.testing.expect(try trace.begin(&request, 1, true, 100, -1));
    try std.testing.expectError(error.ActiveRequest, trace.begin(&request, 1, true, 100, -1));
    try std.testing.expectError(error.ClockWentBackwards, trace.finish(&request, .failed, 99, -1, .{}));
    try std.testing.expectEqual(@as(u64, 1), trace.active);
    try trace.finish(&request, .completed, 101, -1, .{});
    try std.testing.expectError(error.NoActiveRequest, trace.finish(&request, .outstanding, 102, -1, .{}));
    try std.testing.expect(try trace.begin(&request, 1, false, 102, -1));
    try std.testing.expectEqual(@as(u64, 2), request.id);
    try trace.finish(&request, .failed, 103, -1, .{ .kind = .write, .code = 32 });
    try std.testing.expectEqual(@as(u64, 0), trace.active);
    try std.testing.expectEqual(@as(usize, 1), trace.used);
    try std.testing.expectEqual(@as(u64, 1), trace.dropped);
    try std.testing.expectEqual(@as(u64, 1), trace.completed);
    try std.testing.expectEqual(@as(u64, 1), trace.failed);
    var bytes: [4096]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);
    try trace.emit(&writer, 1, .{});
    try std.testing.expect(std.mem.indexOf(u8, writer.buffered(), "started:2 recorded:1 dropped:1") != null);
    try std.testing.expect(std.mem.indexOf(u8, writer.buffered(), "loss-free:0") != null);
}

test "disabled trace does no lifecycle or writer work" {
    var trace = Trace{ .rows = &.{}, .size = 3, .run_cutoff_ns = 0 };
    var request = Request{};
    try std.testing.expect(!try trace.begin(&request, 0, true, std.math.maxInt(u64), -1));
    try trace.finish(&request, .failed, 0, -1, .{});
    var writer: std.Io.Writer = .failing;
    try trace.emit(&writer, 1, .{ .attempted = 1 });
    try std.testing.expectEqual(@as(u64, 0), trace.started);
    try std.testing.expectEqual(@as(u64, 0), trace.dropped);
}

test "timestamp and counter overflow return errors without starting a request" {
    var rows: [1]Record = undefined;
    var trace = Trace{ .rows = &rows, .size = 64, .run_cutoff_ns = std.math.maxInt(u64) };
    var request = Request{};
    try std.testing.expectError(error.Overflow, trace.begin(&request, 0, true, std.math.maxInt(u64) - 1, -1));
    try std.testing.expect(!request.active);
    trace.started = std.math.maxInt(u64);
    try std.testing.expectError(error.Overflow, trace.begin(&request, 0, true, 1, -1));
    try std.testing.expect(!request.active);
    try std.testing.expectError(error.InvalidClockValue, monotonicNs(-1, 0));
    try std.testing.expectError(error.InvalidClockValue, monotonicNs(0, -1));
    try std.testing.expectError(error.InvalidClockValue, monotonicNs(0, 1_000_000_000));
    try std.testing.expectError(error.Overflow, monotonicNs(std.math.maxInt(i64), 0));
    try std.testing.expectEqual(@as(u64, 5_000_000_123), try monotonicNs(5, 123));
}

const TestSink = struct {
    steps: []const union(enum) { count: usize, interrupted, failed },
    next: usize = 0,
    bytes: [16]u8 = undefined,
    used: usize = 0,

    pub fn write(self: *TestSink, bytes: []const u8) !usize {
        const step = self.steps[self.next];
        self.next += 1;
        switch (step) {
            .interrupted => return error.Interrupted,
            .failed => return error.WriteFailed,
            .count => |count| {
                const n = @min(count, bytes.len);
                @memcpy(self.bytes[self.used..][0..n], bytes[0..n]);
                self.used += n;
                return n;
            },
        }
    }
};

test "checked output retries interruptions and short writes and rejects zero and errors" {
    var sink = TestSink{ .steps = &.{ .interrupted, .{ .count = 2 }, .interrupted, .{ .count = 9 } } };
    try writeAll(&sink, "abcdef");
    try std.testing.expectEqualStrings("abcdef", sink.bytes[0..sink.used]);
    var zero = TestSink{ .steps = &.{.{ .count = 0 }} };
    try std.testing.expectError(error.ZeroProgress, writeAll(&zero, "a"));
    var failed = TestSink{ .steps = &.{ .{ .count = 1 }, .failed } };
    try std.testing.expectError(error.WriteFailed, writeAll(&failed, "ab"));
    try std.testing.expectEqual(@as(usize, 1), failed.used);
}

const FlushProbe = struct {
    writer: std.Io.Writer,
    calls: usize = 0,
    fail_at: usize,

    fn flush(writer: *std.Io.Writer) std.Io.Writer.Error!void {
        const self: *FlushProbe = @fieldParentPtr("writer", writer);
        self.calls += 1;
        if (self.calls == self.fail_at) return error.WriteFailed;
    }
};

test "serialization keeps health unobserved and requires checked records and terminal flush" {
    var rows: [1]Record = undefined;
    var trace = Trace{ .rows = &rows, .size = 64, .run_cutoff_ns = 10 };
    var request = Request{};
    try std.testing.expect(try trace.begin(&request, 0, true, 1, 2));
    var bytes: [4096]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);
    try std.testing.expectError(error.UnfinishedRequests, trace.emit(&writer, 9, .{}));
    try trace.finish(&request, .completed, 5_000_000_001, 2, .{});
    try std.testing.expectError(error.UnreconciledSetup, trace.emit(&writer, 9, .{ .attempted = 1 }));
    try trace.emit(&writer, 9, .{ .attempted = 3, .ready = 1, .failed = 1, .outstanding = 1 });
    const text = writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, text, "latency:5000000000") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "generator-health:healthy") == null);
    try std.testing.expect(std.mem.indexOf(u8, text, "generator-health:unobserved") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "cpu-unknown:-1") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "setup-attempted:3 setup-ready:1 setup-failed:1 setup-outstanding:1") != null);
    const footer = std.mem.indexOf(u8, text, "rr-request-summary").?;
    const row = std.mem.indexOf(u8, text, "rr-request id:").?;
    try std.testing.expect(footer > row);
    try std.testing.expect(std.mem.indexOf(u8, text[footer..], "rr-request id:") == null);

    var short = std.Io.Writer.fixed(bytes[0 .. row + 10]);
    try std.testing.expectError(error.WriteFailed, trace.emit(&short, 9, .{}));
    try std.testing.expect(std.mem.indexOf(u8, short.buffered(), "rr-request-summary") == null);
    for ([_]usize{ 1, 2 }) |fail_at| {
        var probe = FlushProbe{
            .writer = .{ .buffer = &bytes, .vtable = &.{ .drain = std.Io.Writer.fixedDrain, .flush = FlushProbe.flush } },
            .fail_at = fail_at,
        };
        try std.testing.expectError(error.WriteFailed, trace.emit(&probe.writer, 9, .{}));
        try std.testing.expectEqual(fail_at, probe.calls);
        const has_footer = std.mem.indexOf(u8, probe.writer.buffered(), "rr-request-summary") != null;
        try std.testing.expectEqual(fail_at == 2, has_footer);
    }
}

// ---------------------------------------------------------------------------
// armed payload verification (version 3)
// ---------------------------------------------------------------------------

const test_run_id: payload.RunId = .{ 0xde, 0xad, 0xbe, 0xef, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xa, 0xb };

fn armedTrace(rows: []Record, size: usize) Trace {
    return .{ .rows = rows, .size = size, .run_cutoff_ns = 10_000_000_000, .generator = 4, .backend = 2, .verify = .{ .run_id = test_run_id } };
}

fn identified(trace: *Trace, request: *Request, connection: u32, first: bool, at: u64, sequence: u64) !void {
    try std.testing.expect(try trace.begin(request, connection, first, at, -1));
    request.generation = 1;
    request.sequence = sequence;
}

const HEALTH = "generator-health:unobserved proxy-health:unobserved backend-health:unobserved collector-health:unobserved";

test "unarmed output is version 2 and carries no verification vocabulary" {
    var rows: [1]Record = undefined;
    var trace = Trace{ .rows = &rows, .size = 64, .run_cutoff_ns = 1000 };
    try std.testing.expect(!trace.armed());
    try std.testing.expectEqual(@as(u8, 2), trace.version());
    var request = Request{};
    try std.testing.expect(try trace.begin(&request, 0, true, 1, -1));
    try trace.finish(&request, .completed, 5, -1, .{});
    try std.testing.expectEqual(Integrity.unverified, rows[0].integrity);
    var bytes: [4096]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);
    try trace.emit(&writer, 1, .{});
    const text = writer.buffered();
    try std.testing.expect(std.mem.startsWith(u8, text, "rr-request-evidence version:2 generator:0 backend:0 pid:1 listed:1 dropped:0 size:64 request-budget:100000000 run-cutoff:1000 cpu-unknown:-1 first-start:handshake-readiness-observed deadline-policy:per-request " ++ HEALTH ++ "\n"));
    try std.testing.expect(std.mem.indexOf(u8, text, "verif") == null);
    try std.testing.expect(std.mem.indexOf(u8, text, "integrity") == null);
    try std.testing.expect(std.mem.indexOf(u8, text, "payload") == null);
    try std.testing.expect(std.mem.indexOf(u8, text, "sequence") == null);
    try std.testing.expect(std.mem.indexOf(u8, text, "generator-cpu-end:-1 " ++ HEALTH ++ "\nrr-request-summary") != null);
    try std.testing.expect(std.mem.endsWith(u8, text, "deadline-drain:complete generator-health:unobserved\n"));
    // Integrity failure kinds do not exist in unarmed mode.
    try std.testing.expect(try trace.begin(&request, 0, false, 6, -1));
    try std.testing.expectError(error.UnarmedIntegrityFailure, trace.finish(&request, .failed, 7, -1, .{ .kind = .payload_mismatch }));
    try std.testing.expectError(error.UnarmedIntegrityFailure, trace.finish(&request, .failed, 7, -1, .{ .kind = .excess, .code = 3 }));
}

test "armed completion requires the whole response verified" {
    var rows: [1]Record = undefined;
    var trace = armedTrace(&rows, 64);
    try std.testing.expect(trace.armed());
    try std.testing.expectEqual(@as(u8, 3), trace.version());
    var request = Request{};
    try identified(&trace, &request, 0, true, 1, 1);
    const full = Progress{ .sent = 64, .received = 64, .verified = 64 };
    try std.testing.expectError(error.UnverifiedCompletion, trace.finishObserved(&request, .completed, 5, -1, .{}, .{ .sent = 64, .received = 64, .verified = 63 }));
    try std.testing.expectError(error.UnverifiedCompletion, trace.finishObserved(&request, .completed, 5, -1, .{}, .{ .sent = 64, .received = 66, .verified = 64, .excess = 2 }));
    try std.testing.expectError(error.UnverifiedCompletion, trace.finishObserved(&request, .completed, 5, -1, .{}, .{ .sent = 64, .received = 64, .verified = 64, .mismatch = .{ .offset = 0, .expected = 1, .actual = 2 } }));
    try std.testing.expectError(error.UnverifiedCompletion, trace.finishObserved(&request, .completed, 5, -1, .{}, .{}));
    // A verified response certifies nothing unless exactly one complete
    // request payload was written.
    try std.testing.expectError(error.UnverifiedCompletion, trace.finishObserved(&request, .completed, 5, -1, .{}, .{ .sent = 63, .received = 64, .verified = 64 }));
    try std.testing.expectError(error.UnverifiedCompletion, trace.finishObserved(&request, .completed, 5, -1, .{}, .{ .sent = 0, .received = 64, .verified = 64 }));
    try std.testing.expectError(error.UnverifiedCompletion, trace.finishObserved(&request, .completed, 5, -1, .{}, .{ .sent = 65, .received = 64, .verified = 64 }));
    try std.testing.expectError(error.UnverifiedCompletion, trace.finishObserved(&request, .completed, 5, -1, .{}, .{ .sent = 128, .received = 64, .verified = 64 }));
    try std.testing.expect(request.active);
    try std.testing.expectEqual(@as(u64, 0), trace.completed);
    try trace.finishObserved(&request, .completed, 5, -1, .{}, full);
    try std.testing.expectEqual(Integrity.verified, rows[0].integrity);
    try std.testing.expectEqual(@as(u64, 1), rows[0].sequence);
    try std.testing.expectEqual(@as(u64, 1), trace.completed);
    try std.testing.expectEqual(@as(u64, 0), trace.integrityFailures());
    // Identity is mandatory once armed.
    try std.testing.expect(try trace.begin(&request, 0, false, 6, -1));
    try std.testing.expectError(error.MissingIdentity, trace.finishObserved(&request, .completed, 7, -1, .{}, full));
    request.generation = 1;
    try std.testing.expectError(error.MissingIdentity, trace.finishObserved(&request, .completed, 7, -1, .{}, full));
}

test "corruption truncation and excess are retained failures and never completions" {
    var rows: [6]Record = undefined;
    var trace = armedTrace(&rows, 64);
    var request = Request{};
    const mismatch = payload.Mismatch{ .offset = 40, .expected = 7, .actual = 6 };
    try identified(&trace, &request, 1, true, 1, 1);
    try std.testing.expectError(error.MissingMismatch, trace.finishObserved(&request, .failed, 2, -1, .{ .kind = .payload_mismatch }, .{ .sent = 64, .received = 64, .verified = 40 }));
    try trace.finishObserved(&request, .failed, 2, -1, .{ .kind = .payload_mismatch }, .{ .sent = 64, .received = 64, .verified = 40, .mismatch = mismatch });
    try identified(&trace, &request, 1, false, 3, 2);
    try trace.finishObserved(&request, .failed, 4, -1, .{ .kind = .peer_eof }, .{ .sent = 64, .received = 10, .verified = 10 });
    try identified(&trace, &request, 1, false, 5, 3);
    try std.testing.expectError(error.MissingExcess, trace.finishObserved(&request, .failed, 6, -1, .{ .kind = .excess, .code = 2 }, .{ .sent = 64, .received = 66, .verified = 64 }));
    try trace.finishObserved(&request, .failed, 6, -1, .{ .kind = .excess, .code = 2 }, .{ .sent = 64, .received = 66, .verified = 64, .excess = 2 });
    try identified(&trace, &request, 1, false, 7, 4);
    try trace.finishObserved(&request, .failed, 8, -1, .{ .kind = .read, .code = 104 }, .{ .sent = 64, .received = 3, .verified = 3 });
    try identified(&trace, &request, 1, false, 9, 5);
    // Corruption observed during deadline drain keeps its exact late outcome.
    try trace.finishObserved(&request, .failed, 10_000_000_500, -1, .{ .kind = .payload_mismatch }, .{ .sent = 64, .received = 1, .verified = 0, .mismatch = .{ .offset = 0, .expected = 'Z', .actual = 'x' } });
    try identified(&trace, &request, 1, false, 11, 6);
    try trace.finishObserved(&request, .outstanding, 100_000_011, -1, .{}, .{ .sent = 20, .received = 0, .verified = 0 });

    try std.testing.expectEqual(Integrity.mismatch, rows[0].integrity);
    try std.testing.expectEqual(Integrity.truncated, rows[1].integrity);
    try std.testing.expectEqual(Integrity.excess, rows[2].integrity);
    try std.testing.expectEqual(Integrity.incomplete, rows[3].integrity);
    try std.testing.expectEqual(Integrity.mismatch, rows[4].integrity);
    try std.testing.expectEqual(Integrity.incomplete, rows[5].integrity);
    try std.testing.expectEqual(@as(u64, 10_000_000_500), rows[4].observed_ns);
    try std.testing.expect(rows[4].deadline_violation);
    try std.testing.expectEqual(@as(u64, 0), trace.completed);
    try std.testing.expectEqual(@as(u64, 5), trace.failed);
    try std.testing.expectEqual(@as(u64, 2), trace.mismatches);
    try std.testing.expectEqual(@as(u64, 1), trace.truncated);
    try std.testing.expectEqual(@as(u64, 1), trace.excess);
    try std.testing.expectEqual(@as(u64, 4), trace.integrityFailures());

    var bytes: [8192]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);
    try trace.emit(&writer, 9, .{ .attempted = 1, .ready = 1 });
    const text = writer.buffered();
    try std.testing.expect(std.mem.startsWith(u8, text, "rr-request-evidence version:3 generator:4 backend:2 pid:9 listed:6 dropped:0 size:64 "));
    try std.testing.expect(std.mem.indexOf(u8, text, HEALTH ++ " verification-armed:1 payload-scheme:rr-identity-v1 payload-run-id:deadbeef000102030405060708090a0b completion-rule:full-response-byte-verified stream-completeness:not-claimed\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "status:error start:1 complete:0 observed:2 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "error-kind:payload_mismatch error-code:0 generator-cpu-start:-1 generator-cpu-end:-1 " ++ HEALTH ++ " generation:1 sequence:1 sent:64 received:64 verified:40 integrity:mismatch excess-bytes:0 mismatch-offset:40 mismatch-expected:7 mismatch-actual:6\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "error-kind:peer_eof error-code:0 generator-cpu-start:-1 generator-cpu-end:-1 " ++ HEALTH ++ " generation:1 sequence:2 sent:64 received:10 verified:10 integrity:truncated excess-bytes:0 mismatch:none\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "error-kind:excess error-code:2 generator-cpu-start:-1 generator-cpu-end:-1 " ++ HEALTH ++ " generation:1 sequence:3 sent:64 received:66 verified:64 integrity:excess excess-bytes:2 mismatch:none\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "sequence:4 sent:64 received:3 verified:3 integrity:incomplete excess-bytes:0 mismatch:none\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "status:outstanding ") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "sequence:6 sent:20 received:0 verified:0 integrity:incomplete excess-bytes:0 mismatch:none\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "mismatch-offset:0 mismatch-expected:90 mismatch-actual:120\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, text, "deadline-incomplete:0 deadline-drain:complete generator-health:unobserved verification-armed:1 verified:0 integrity-failures:4 mismatch:2 truncated:1 excess:1\n"));
    try std.testing.expect(std.mem.indexOf(u8, text, "integrity:verified") == null);
}

test "armed output survives every required size and reports overflow with terminal integrity totals" {
    for ([_]usize{ 64, 16 * 1024, 32 * 1024, 64 * 1024, 128 * 1024 }) |size| {
        var rows: [1]Record = undefined;
        var trace = armedTrace(&rows, size);
        var request = Request{};
        try identified(&trace, &request, 0, true, 1, 1);
        try trace.finishObserved(&request, .completed, 2, -1, .{}, .{ .sent = size, .received = size, .verified = size });
        try identified(&trace, &request, 0, false, 3, 2);
        try trace.finishObserved(&request, .failed, 4, -1, .{ .kind = .excess, .code = 1 }, .{ .sent = size, .received = size + 1, .verified = size, .excess = 1 });
        try std.testing.expectEqual(@as(u64, 1), trace.dropped);
        var bytes: [8192]u8 = undefined;
        var writer = std.Io.Writer.fixed(&bytes);
        try trace.emit(&writer, 1, .{});
        const text = writer.buffered();
        try std.testing.expect(std.mem.indexOf(u8, text, "integrity:verified excess-bytes:0 mismatch:none\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "loss-free:0") != null);
        try std.testing.expect(std.mem.endsWith(u8, text, "verification-armed:1 verified:1 integrity-failures:1 mismatch:0 truncated:0 excess:1\n"));
    }
}
