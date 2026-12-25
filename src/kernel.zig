//! kernel.zig — kernel support (ADR-0027): which kernel features this
//! configuration needs, and whether this kernel has them.
//!
//! `check` decides once, on the main thread, before any worker ring exists. It
//! sets up one probe ring with the flags every worker ring uses (`ring_flags`)
//! and decides from the kernel's own answers on that ring: every core kernel
//! feature, and every optional kernel feature the configuration turns on
//! (`Needs.of`). A refusal names its cause, with the errno, and the fix, once.
//! Workers rely on the verdict: they apply the knobs, and none of them asks
//! the kernel again whether it can (#128).

const std = @import("std");
const builtin = @import("builtin");
const sys = @import("sys.zig");
const config = @import("config.zig");

const linux = sys.linux;
const fd_t = sys.fd_t;

/// The kernel floor: the oldest release zl4 is tested and supported on. A
/// kernel below it still starts when its io_uring has every core kernel
/// feature, because a vendor kernel can carry newer io_uring than its release
/// says; `check` then says it is unsupported.
const floor: Version = .{ .major = 7, .minor = 3 };

const Version = struct {
    major: u32,
    minor: u32,

    /// "6.12.115-generic" -> 6.12; null when the release does not start with
    /// two dotted numbers.
    fn parse(release: []const u8) ?Version {
        var it = std.mem.tokenizeAny(u8, release, ".-+_ ");
        const major = std.fmt.parseInt(u32, it.next() orelse return null, 10) catch return null;
        const minor = std.fmt.parseInt(u32, it.next() orelse return null, 10) catch return null;
        return .{ .major = major, .minor = minor };
    }

    fn atLeast(self: Version, other: Version) bool {
        return self.major > other.major or (self.major == other.major and self.minor >= other.minor);
    }
};

/// The setup flags of every worker ring, and of the probe ring `check` decides
/// on, so that its verdict holds for theirs. All four are core kernel
/// features. SINGLE_ISSUER + DEFER_TASKRUN move completion processing into the
/// worker's own io_uring_enter() instead of running it from IPI/softirq
/// context: far less scheduler noise and measurably better tail latency
/// (ADR-0003). A worker adds IORING_SETUP_CQSIZE for its CQ size.
pub const ring_flags: u32 = linux.IORING_SETUP_CLAMP | linux.IORING_SETUP_SUBMIT_ALL |
    linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN;

/// The io_uring opcodes zl4 issues on every kernel: core kernel features.
const core_ops = [_]linux.IORING_OP{
    .NOP,     .READ, .ACCEPT,  .CONNECT, .CLOSE,        .RECV,
    .RECVMSG, .SEND, .SENDMSG, .TIMEOUT, .LINK_TIMEOUT, .ASYNC_CANCEL,
};

/// The opcodes `zerocopy_min` issues: an optional kernel feature, required
/// only when a TCP listener turns it on.
const zero_copy_ops = [_]linux.IORING_OP{ .SEND_ZC, .SENDMSG_ZC };

/// The optional kernel features a configuration turns on. Each is opt-in, so
/// a kernel that lacks one refuses to start rather than falling back: a knob
/// that silently did not apply would make two runs of the same configuration
/// read as a measured difference (ADR-0027 §5).
pub const Needs = struct {
    /// `SEND_ZC` and `SENDMSG_ZC`, for `zerocopy_min` on a TCP listener.
    zero_copy: bool = false,
    /// `IORING_FEAT_RECVSEND_BUNDLE`, for `recv_bundle`.
    recv_bundle: bool = false,
    /// `IORING_REGISTER_NAPI` with the settings every worker registers, for
    /// `napi_busy_poll`, `napi_prefer_busy_poll` and `napi_tracking`.
    napi: ?Napi = null,

    pub const Napi = struct {
        busy_poll_us: u32,
        prefer: bool = false,
        tracking: config.NapiTracking = .dynamic,
    };

    /// The optional kernel features `cfg` turns on.
    pub fn of(cfg: *const config.Config) Needs {
        return .{
            .zero_copy = for (cfg.listeners) |*l| {
                if (sendsZeroCopy(l)) break true;
            } else false,
            .recv_bundle = cfg.recv_bundle,
            .napi = if (cfg.napi_busy_poll_us == 0) null else .{
                .busy_poll_us = cfg.napi_busy_poll_us,
                .prefer = cfg.napi_prefer_busy_poll,
                .tracking = cfg.napi_tracking,
            },
        };
    }
};

/// Whether `l` turns zero-copy send on: `zerocopy_min` on a TCP listener. UDP
/// never sends zero-copy, whatever its block says.
pub fn sendsZeroCopy(l: *const config.Listener) bool {
    return l.proto == .tcp and l.zerocopy_min != 0;
}

/// Registers NAPI busy polling on `ring_fd` as `napi` sets it, and returns
/// io_uring_register's raw result. `check` registers through it on its probe
/// ring and every worker on its own ring, so the probe's answer is the one a
/// worker gets.
pub fn registerNapi(ring_fd: fd_t, napi: Needs.Napi) usize {
    return sys.registerNapi(ring_fd, napi.busy_poll_us, napi.prefer, napi.tracking == .static);
}

pub const Error = error{
    /// io_uring was refused: `kernel.io_uring_disabled`, a seccomp profile or
    /// a security module.
    IoUringBlocked,
    /// An io_uring syscall does not exist here, or a filter answers ENOSYS.
    IoUringMissing,
    /// io_uring is there but lacks a core kernel feature.
    KernelTooOld,
    /// io_uring lacks an optional kernel feature the configuration turns on.
    FeatureUnavailable,
    /// Something else failed (resources, limits); the message has the errno.
    IoUringSetupFailed,
};

/// Before any worker ring exists, checks that this kernel's io_uring has every
/// core kernel feature, and every optional one `needs` turns on, and that the
/// process may use it. It sets up a ring with the flags every worker ring
/// uses, requires the single mmap and the enter's extended argument
/// (IORING_FEAT_EXT_ARG) and the limit on a multishot receive, lists the
/// opcodes, and submits a NOP and waits for its completion, so a policy that allows setup but refuses
/// `io_uring_enter` or `io_uring_register` is caught here too, not after the
/// workers report running. Then it checks what `needs` turns on: the zero-copy
/// opcodes in the list, the bundle bit in the setup's features, and NAPI busy
/// polling, registered on the probe ring as every worker will register it. A
/// refusal names its cause, with the errno, and the fix. Capabilities decide,
/// not the release string; a release below the floor only earns a warning
/// (ADR-0027).
pub fn check(needs: Needs) Error!void {
    var uts: linux.utsname = undefined;
    const release = releaseOf(&uts);
    var probe = try Probe.open(release);
    defer probe.close();
    if (!try probe.limitsReceive()) {
        sys.err("kernel {s} lacks the limit on a multishot receive (Linux 6.17), which zl4 always uses; the supported floor is {d}.{d}", .{ release, floor.major, floor.minor });
        return error.KernelTooOld;
    }
    try probe.require(needs);
    if (Version.parse(release)) |v| if (!v.atLeast(floor))
        sys.warn("kernel {s} is older than the supported floor {d}.{d}: zl4 starts because its io_uring has every core kernel feature, but this kernel is not tested (ADR-0027)", .{ release, floor.major, floor.minor });
}

fn releaseOf(uts: *linux.utsname) []const u8 {
    return if (linux.errno(linux.uname(uts)) == .SUCCESS)
        std.mem.sliceTo(&uts.release, 0)
    else
        "(unknown)";
}

/// The ring `check` decides on, set up as every worker ring is, with what the
/// kernel answered about it.
const Probe = struct {
    /// The kernel's release, for messages.
    release: []const u8,
    /// `ring.features` holds the setup's feature bits.
    ring: linux.IoUring,
    /// The opcodes this kernel lists (IORING_REGISTER_PROBE).
    ops: linux.io_uring_probe,

    /// Sets the probe ring up and checks that the process may use it: the
    /// setup flags, the single mmap, `io_uring_register` (it lists the
    /// opcodes) and `io_uring_enter` (it submits a NOP and waits for it).
    fn open(release: []const u8) Error!Probe {
        var p = std.mem.zeroInit(linux.io_uring_params, .{ .flags = ring_flags });
        const rc = linux.io_uring_setup(2, &p);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .PERM, .ACCES => {
                explainBlocked(release);
                return error.IoUringBlocked;
            },
            .NOSYS => {
                sys.err("io_uring is not available on kernel {s}: io_uring_setup answered ENOSYS. The kernel is built without CONFIG_IO_URING, or a seccomp profile answers ENOSYS for it; see \"Deployment\" in the README", .{release});
                return error.IoUringMissing;
            },
            .INVAL => {
                sys.err("kernel {s} lacks io_uring features zl4 always uses: SINGLE_ISSUER with DEFER_TASKRUN needs Linux 6.1, and the supported floor is {d}.{d}", .{ release, floor.major, floor.minor });
                return error.KernelTooOld;
            },
            else => |e| {
                sys.err("io_uring_setup failed on kernel {s}: {s} (errno {d})", .{ release, errnoName(e), @backingInt(e) });
                return error.IoUringSetupFailed;
            },
        }
        const fd: fd_t = @intCast(rc);
        if (p.features & linux.IORING_FEAT_SINGLE_MMAP == 0) {
            sys.closeFd(fd);
            sys.err("kernel {s} lacks IORING_FEAT_SINGLE_MMAP (Linux 5.4), which zl4 always uses; the supported floor is {d}.{d}", .{ release, floor.major, floor.minor });
            return error.KernelTooOld;
        }
        // Map the queues with std's constructors, as `Worker.observedSetup` does.
        var sq = linux.IoUring.SubmissionQueue.init(fd, p) catch |e| {
            sys.closeFd(fd);
            sys.err("kernel {s}: mapping an io_uring submission queue failed: {s}", .{ release, @errorName(e) });
            return error.IoUringSetupFailed;
        };
        const cq = linux.IoUring.CompletionQueue.init(fd, p, sq) catch |e| {
            sq.deinit();
            sys.closeFd(fd);
            sys.err("kernel {s}: mapping an io_uring completion queue failed: {s}", .{ release, @errorName(e) });
            return error.IoUringSetupFailed;
        };
        var probe: Probe = .{
            .release = release,
            .ring = .{ .fd = fd, .sq = sq, .cq = cq, .flags = p.flags, .features = p.features },
            .ops = std.mem.zeroInit(linux.io_uring_probe, .{}),
        };
        errdefer probe.close();

        const prc = linux.io_uring_register(fd, .REGISTER_PROBE, &probe.ops, probe.ops.ops.len);
        if (linux.errno(prc) != .SUCCESS) {
            const e = linux.errno(prc);
            const kind = classify(e);
            switch (kind) {
                error.IoUringBlocked, error.IoUringMissing => sys.err("io_uring_register was refused on kernel {s} with {s} (errno {d}) after io_uring_setup was allowed: a seccomp profile or a security module blocks part of io_uring. Allow io_uring_setup, io_uring_enter and io_uring_register; see \"Deployment\" in the README", .{ release, errnoName(e), @backingInt(e) }),
                error.KernelTooOld => sys.err("kernel {s} cannot list its io_uring opcodes (IORING_REGISTER_PROBE, Linux 5.6, answered {s}); the supported floor is {d}.{d}", .{ release, errnoName(e), floor.major, floor.minor }),
                else => sys.err("io_uring_register(IORING_REGISTER_PROBE) failed on kernel {s}: {s} (errno {d})", .{ release, errnoName(e), @backingInt(e) }),
            }
            return kind;
        }

        // Advertised opcodes are not permission to submit or wait: run one.
        const nop_tag: u64 = 0x7a6c_345f_6e6f_70; // "zl4_nop"
        const sqe = probe.ring.get_sqe() catch unreachable; // a fresh two-entry ring has room
        sqe.prep_nop();
        sqe.user_data = nop_tag;
        const erc = linux.io_uring_enter(fd, probe.ring.flush_sq(), 1, linux.IORING_ENTER_GETEVENTS, null);
        if (linux.errno(erc) != .SUCCESS) {
            const e = linux.errno(erc);
            const kind = classify(e);
            switch (kind) {
                error.IoUringBlocked, error.IoUringMissing => sys.err("io_uring_enter was refused on kernel {s} with {s} (errno {d}) after io_uring_setup was allowed: a seccomp profile or a security module blocks part of io_uring. Allow io_uring_setup, io_uring_enter and io_uring_register; see \"Deployment\" in the README", .{ release, errnoName(e), @backingInt(e) }),
                else => sys.err("io_uring_enter failed on kernel {s}: {s} (errno {d})", .{ release, errnoName(e), @backingInt(e) }),
            }
            return if (kind == error.KernelTooOld) error.IoUringSetupFailed else kind;
        }
        const cqe: ?linux.io_uring_cqe = if (probe.ring.cq_ready() > 0) probe.ring.copy_cqe() catch null else null;
        if (cqe == null or cqe.?.user_data != nop_tag or cqe.?.res != 0) {
            sys.err("kernel {s}: io_uring_enter returned without the probe NOP's completion", .{release});
            return error.IoUringSetupFailed;
        }
        return probe;
    }

    /// Whether a multishot receive can be told how much it may receive in all
    /// (`optlen`, Linux 6.17), as every TCP receive is (`tcp.armRecv`). One
    /// for no file: a kernel that knows the limit gets as far as the file.
    fn limitsReceive(self: *Probe) Error!bool {
        const sqe = self.ring.get_sqe() catch unreachable; // nothing is queued
        sqe.prep_rw(.RECV, -1, 0, 0, 0);
        sqe.ioprio = linux.IORING_RECV_MULTISHOT;
        sqe.flags = linux.IOSQE_BUFFER_SELECT;
        sqe.splice_fd_in = 1;
        const rc = linux.io_uring_enter(self.ring.fd, self.ring.flush_sq(), 1, linux.IORING_ENTER_GETEVENTS, null);
        const cqe: ?linux.io_uring_cqe = if (linux.errno(rc) == .SUCCESS and self.ring.cq_ready() > 0) self.ring.copy_cqe() catch null else null;
        const e = if (cqe) |c| c.err() else linux.errno(rc);
        switch (e) {
            .BADF => return true,
            .INVAL => return false,
            else => {
                sys.err("kernel {s} answered {s} (errno {d}) to a receive on the probe ring: a security policy may refuse that opcode, and zl4 always uses it", .{ self.release, errnoName(e), @backingInt(e) });
                return if (classify(e) == error.IoUringBlocked) error.IoUringBlocked else error.IoUringSetupFailed;
            },
        }
    }

    /// Checks that the kernel lists every core opcode and has the enter's
    /// extended argument, and has what `needs`
    /// turns on: the zero-copy pair in its opcode list, the bundle bit in the
    /// setup's features, which this kernel answers the same for every ring,
    /// and NAPI busy polling, registered on this ring as on a worker's.
    fn require(self: *const Probe, needs: Needs) Error!void {
        if (missingOp(&self.ops, needs)) |op| {
            if (std.mem.findScalar(linux.IORING_OP, &core_ops, op) != null) {
                sys.err("kernel {s} lacks the io_uring opcode {s}, which zl4 always uses; the supported floor is {d}.{d}", .{ self.release, @tagName(op), floor.major, floor.minor });
                return error.KernelTooOld;
            }
            sys.err("zerocopy_min is on, but kernel {s} lacks the io_uring opcode {s} (SEND_ZC is Linux 6.0, SENDMSG_ZC 6.1): turn zerocopy_min off, or run a kernel that has both", .{ self.release, @tagName(op) });
            return error.FeatureUnavailable;
        }
        // A draining worker bounds its wait with a timeout passed to the
        // enter (`Worker.submitAndWaitUntil`). Like the bundle bit, the
        // kernel answers it the same for every ring.
        if (self.ring.features & linux.IORING_FEAT_EXT_ARG == 0) {
            sys.err("kernel {s} lacks IORING_FEAT_EXT_ARG (Linux 5.11), which zl4 always uses; the supported floor is {d}.{d}", .{ self.release, floor.major, floor.minor });
            return error.KernelTooOld;
        }
        if (needs.recv_bundle and self.ring.features & sys.IORING_FEAT_RECVSEND_BUNDLE == 0) {
            sys.err("recv_bundle is on, but kernel {s} lacks IORING_FEAT_RECVSEND_BUNDLE (Linux 6.10): turn recv_bundle off, or run a kernel that has it", .{self.release});
            return error.FeatureUnavailable;
        }
        if (needs.napi) |napi| try self.requireNapi(napi);
    }

    /// Registers NAPI busy polling on this ring with the settings every worker
    /// will register on its own, so a kernel that would refuse the workers
    /// refuses here, once. Its answer depends on the kernel's version and
    /// build and on the process's policy, which the workers inherit, not on
    /// the ring's size or flags, as long as the ring's own creator asks.
    /// Closing the ring releases the registration
    /// (docs/research/2026-11-02-optional-kernel-feature-probe.md).
    fn requireNapi(self: *const Probe, napi: Needs.Napi) Error!void {
        const e = linux.errno(registerNapi(self.ring.fd, napi));
        if (e != .SUCCESS) return self.refuseNapi(napi, e);
    }

    /// Explains a failed NAPI registration, distinguishing missing features
    /// from policy and resource refusals.
    fn refuseNapi(self: *const Probe, napi: Needs.Napi, e: linux.E) Error!void {
        const kind = classify(e);
        switch (kind) {
            error.KernelTooOld => {},
            error.IoUringBlocked, error.IoUringMissing => {
                sys.err("io_uring_register(IORING_REGISTER_NAPI) was refused on kernel {s} with {s} (errno {d}) where IORING_REGISTER_PROBE was allowed: a seccomp profile or an io_uring restriction blocks NAPI registration. Allow it, or turn napi_busy_poll off; see \"Deployment\" in the README", .{ self.release, errnoName(e), @backingInt(e) });
                return kind;
            },
            else => {
                sys.err("io_uring_register(IORING_REGISTER_NAPI) failed on kernel {s}: {s} (errno {d})", .{ self.release, errnoName(e), @backingInt(e) });
                return kind;
            },
        }
        // Only static EINVAL needs a dynamic diagnostic: static tracking is
        // Linux 6.13 and NAPI 6.9. Preserve the retry's own refusal; if it
        // succeeds, static alone is missing. Dynamic cannot retry again.
        if (napi.tracking == .static and e == .INVAL) {
            var dynamic = napi;
            dynamic.tracking = .dynamic;
            try self.requireNapi(dynamic);
            sys.err("napi_tracking static is on, but kernel {s} lacks IO_URING_NAPI_TRACKING_STATIC (Linux 6.13; IORING_REGISTER_NAPI answered {s}): set napi_tracking dynamic, or run a kernel that has it", .{ self.release, errnoName(e) });
        } else if (e == .OPNOTSUPP) {
            sys.err("napi_busy_poll is on, but kernel {s} is built without CONFIG_NET_RX_BUSY_POLL (IORING_REGISTER_NAPI answered EOPNOTSUPP): turn napi_busy_poll off, or run a kernel built with it", .{self.release});
        } else {
            sys.err("napi_busy_poll is on, but kernel {s} lacks IORING_REGISTER_NAPI (Linux 6.9; it answered {s}): turn napi_busy_poll off, or run a kernel that has it", .{ self.release, errnoName(e) });
        }
        return error.FeatureUnavailable;
    }

    fn close(self: *Probe) void {
        self.ring.deinit();
    }
};

/// The first opcode `ops` lacks of those `needs` require: every core one,
/// then the zero-copy pair when `zerocopy_min` is on.
fn missingOp(ops: *const linux.io_uring_probe, needs: Needs) ?linux.IORING_OP {
    for (core_ops) |op| if (!ops.is_supported(op)) return op;
    if (needs.zero_copy) for (zero_copy_ops) |op| if (!ops.is_supported(op)) return op;
    return null;
}

/// What a refused `io_uring_register` or `io_uring_enter` means. EPERM and
/// EACCES are a policy (seccomp, a security module), ENOSYS a missing or
/// filtered syscall, EINVAL or EOPNOTSUPP an operation this kernel lacks;
/// anything else (ENOMEM, EINTR, ...) is reported with its errno.
fn classify(e: linux.E) Error {
    return switch (e) {
        .PERM, .ACCES => error.IoUringBlocked,
        .NOSYS => error.IoUringMissing,
        .INVAL, .OPNOTSUPP => error.KernelTooOld,
        else => error.IoUringSetupFailed,
    };
}

fn errnoName(e: linux.E) []const u8 {
    return std.enums.tagName(linux.E, e) orelse "an unnamed errno";
}

/// EPERM from `io_uring_setup`: `kernel.io_uring_disabled` (Linux 6.6+; RHEL
/// 9.3+ and 10 default it to 2) or, when that allows io_uring, a seccomp
/// profile or a security module.
fn explainBlocked(release: []const u8) void {
    switch (firstByte("/proc/sys/kernel/io_uring_disabled") orelse '0') {
        '2' => sys.err("io_uring is disabled on this host (kernel.io_uring_disabled = 2, the RHEL 9.3+ and 10 default): set it to 0, e.g. sysctl -w kernel.io_uring_disabled=0", .{}),
        '1' => sys.err("io_uring is limited to members of kernel.io_uring_group (kernel.io_uring_disabled = 1): run zl4 in that group, or set kernel.io_uring_disabled to 0", .{}),
        else => sys.err("io_uring_setup was refused on kernel {s} although kernel.io_uring_disabled allows it, so a seccomp profile or a security module is blocking io_uring. Docker 25+, containerd 2.0+, CRI-O and Podman block it by default: run zl4 with a profile that allows io_uring_setup, io_uring_enter and io_uring_register; see \"Deployment\" in the README", .{release}),
    }
}

fn firstByte(path: [*:0]const u8) ?u8 {
    const rc = linux.openat(linux.AT.FDCWD, path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const fd: fd_t = @intCast(rc);
    defer sys.closeFd(fd);
    var b: [1]u8 = undefined;
    const n = linux.read(fd, &b, 1);
    if (linux.errno(n) != .SUCCESS or n != 1) return null;
    return b[0];
}

test "a configuration needs the optional kernel features its knobs turn on, and no others" {
    // The knobs and their features, as the README's kernel table lists them.
    const cases = [_]struct { text: []const u8, needs: Needs }{
        .{ .text = "listen tcp :1 { server 127.0.0.1:2 }", .needs = .{} },
        .{ .text = "listen tcp :1 { zerocopy_min 64k server 127.0.0.1:2 }", .needs = .{ .zero_copy = true } },
        // UDP never sends zero-copy, whatever its block says.
        .{ .text = "listen udp :1 { zerocopy_min 64k server 127.0.0.1:2 }", .needs = .{} },
        .{ .text = "listen udp :1 { zerocopy_min 64k server 127.0.0.1:2 } listen tcp :3 { zerocopy_min 64k server 127.0.0.1:4 }", .needs = .{ .zero_copy = true } },
        .{ .text = "recv_bundle on listen tcp :1 { server 127.0.0.1:2 }", .needs = .{ .recv_bundle = true } },
        .{ .text = "napi_busy_poll 50us listen tcp :1 { server 127.0.0.1:2 }", .needs = .{ .napi = .{ .busy_poll_us = 50 } } },
        .{
            .text = "napi_busy_poll 200 napi_prefer_busy_poll on napi_tracking static listen tcp :1 { server 127.0.0.1:2 }",
            .needs = .{ .napi = .{ .busy_poll_us = 200, .prefer = true, .tracking = .static } },
        },
    };
    for (cases) |case| {
        var cfg = try config.parse(std.testing.allocator, case.text);
        defer cfg.deinit();
        try std.testing.expectEqual(case.needs, Needs.of(&cfg));
    }
}

test "kernel releases parse to major.minor and compare against the floor" {
    const t = std.testing;
    try t.expectEqual(Version{ .major = 6, .minor = 12 }, Version.parse("6.12.115-generic").?);
    try t.expectEqual(Version{ .major = 7, .minor = 0 }, Version.parse("7.0.0-1017-azure").?);
    try t.expectEqual(Version{ .major = 5, .minor = 14 }, Version.parse("5.14.0-570.el9_6.x86_64").?);
    try t.expectEqual(Version{ .major = 6, .minor = 18 }, Version.parse("6.18.60").?);
    try t.expect(Version.parse("Linux") == null);
    try t.expect(Version.parse("6") == null);
    try t.expect(!Version.parse("7.0.0-1017-azure").?.atLeast(floor));
    try t.expect(Version.parse("7.3.11+deb14-amd64").?.atLeast(floor));
    try t.expect(!Version.parse("6.18.71").?.atLeast(floor));
    try t.expect(!Version.parse("5.14.0-570.el9_6.x86_64").?.atLeast(floor));
}

test "a probe lacks the zero-copy opcodes only when zerocopy_min needs them" {
    const t = std.testing;
    var ops = std.mem.zeroInit(linux.io_uring_probe, .{});
    ops.last_op = .SENDMSG_ZC;
    ops.ops_len = @backingInt(linux.IORING_OP.SENDMSG_ZC) + 1;
    for (core_ops) |op| ops.ops[@backingInt(op)].flags = linux.IO_URING_OP_SUPPORTED;

    // Neither zero-copy opcode: only a configuration with zerocopy_min cares.
    try t.expectEqual(@as(?linux.IORING_OP, null), missingOp(&ops, .{}));
    try t.expectEqual(@as(?linux.IORING_OP, .SEND_ZC), missingOp(&ops, .{ .zero_copy = true }));
    // SEND_ZC alone is not enough: multi-buffer chains go SENDMSG_ZC.
    ops.ops[@backingInt(linux.IORING_OP.SEND_ZC)].flags = linux.IO_URING_OP_SUPPORTED;
    try t.expectEqual(@as(?linux.IORING_OP, .SENDMSG_ZC), missingOp(&ops, .{ .zero_copy = true }));
    ops.ops[@backingInt(linux.IORING_OP.SENDMSG_ZC)].flags = linux.IO_URING_OP_SUPPORTED;
    try t.expectEqual(@as(?linux.IORING_OP, null), missingOp(&ops, .{ .zero_copy = true }));
    // A missing core opcode is reported whatever the configuration needs.
    ops.ops[@backingInt(linux.IORING_OP.RECV)].flags = 0;
    try t.expectEqual(@as(?linux.IORING_OP, .RECV), missingOp(&ops, .{}));
    try t.expectEqual(@as(?linux.IORING_OP, .RECV), missingOp(&ops, .{ .zero_copy = true }));
}

test "a refused io_uring_register or io_uring_enter keeps its cause" {
    const t = std.testing;
    try t.expectEqual(error.IoUringBlocked, classify(.PERM));
    try t.expectEqual(error.IoUringBlocked, classify(.ACCES));
    try t.expectEqual(error.IoUringMissing, classify(.NOSYS));
    try t.expectEqual(error.KernelTooOld, classify(.INVAL));
    try t.expectEqual(error.IoUringSetupFailed, classify(.NOMEM));
    try t.expectEqual(error.IoUringSetupFailed, classify(.INTR));
}

test "the test kernel has every core kernel feature, and zero-copy" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    check(.{ .zero_copy = true }) catch |e| switch (e) {
        // Consistent with the ring fixtures: no io_uring here at all.
        error.IoUringBlocked, error.IoUringMissing => return error.SkipZigTest,
        else => return e,
    };
}

/// One `check` in a forked child, with the child's stderr on a pipe: a
/// seccomp filter cannot be lifted once installed, and the pipe keeps what
/// the check logged.
const Child = struct {
    needs: Needs = .{},
    /// A seccomp filter the child installs first.
    deny: ?Deny = null,
    /// Feature bits the probe ring's setup answers without, as a kernel that
    /// lacks them would.
    without_features: u32 = 0,
    /// The original static NAPI registration answered EINVAL. Seccomp cannot
    /// inspect the pointed-to struct to refuse static but allow dynamic.
    static_napi_inval: bool = false,

    /// Answers `syscall` with `errno` instead of running it; with
    /// `register_op`, only that `io_uring_register` opcode.
    const Deny = struct {
        syscall: linux.SYS,
        register_op: ?linux.IORING_REGISTER = null,
        errno: linux.E = .PERM,

        fn install(deny: Deny) !void {
            // Classic BPF, as seccomp takes it: load the syscall number and,
            // for an opcode, arg1's low word (this is a little-endian
            // target); compare; return the errno for the denied call and
            // allow everything else.
            const BPF_LD_W_ABS: u16 = 0x20;
            const BPF_JMP_JEQ_K: u16 = 0x15;
            const BPF_RET_K: u16 = 0x06;
            const nr: sys.SockFilter = .{ .code = BPF_LD_W_ABS, .jt = 0, .jf = 0, .k = @offsetOf(linux.SECCOMP.data, "nr") };
            const syscall: u32 = @intCast(@backingInt(deny.syscall));
            const refuse: sys.SockFilter = .{ .code = BPF_RET_K, .jt = 0, .jf = 0, .k = linux.SECCOMP.RET.ERRNO | @as(u32, @backingInt(deny.errno)) };
            const allow: sys.SockFilter = .{ .code = BPF_RET_K, .jt = 0, .jf = 0, .k = linux.SECCOMP.RET.ALLOW };
            const by_syscall = [_]sys.SockFilter{
                nr,
                .{ .code = BPF_JMP_JEQ_K, .jt = 0, .jf = 1, .k = syscall },
                refuse,
                allow,
            };
            const by_opcode = [_]sys.SockFilter{
                nr,
                .{ .code = BPF_JMP_JEQ_K, .jt = 0, .jf = 3, .k = syscall },
                .{ .code = BPF_LD_W_ABS, .jt = 0, .jf = 0, .k = @offsetOf(linux.SECCOMP.data, "arg1") },
                .{ .code = BPF_JMP_JEQ_K, .jt = 0, .jf = 1, .k = if (deny.register_op) |op| @backingInt(op) else 0 },
                refuse,
                allow,
            };
            const filter: []const sys.SockFilter = if (deny.register_op != null) &by_opcode else &by_syscall;
            const prog = sys.SockFprog{ .len = @intCast(filter.len), .filter = filter.ptr };
            if (linux.errno(linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0)) != .SUCCESS) return error.NoSeccomp;
            if (linux.errno(linux.seccomp(linux.SECCOMP.SET_MODE_FILTER, 0, &prog)) != .SUCCESS) return error.NoSeccomp;
        }
    };

    const Outcome = struct {
        /// How `check` refused, or null when it passed.
        refused: ?Error,
        /// What the child logged, as much as fits.
        log: []const u8,
    };

    /// Exit codes 1... name these; 0 is a pass.
    const refusals = [_]Error{ error.IoUringBlocked, error.IoUringMissing, error.KernelTooOld, error.FeatureUnavailable, error.IoUringSetupFailed };
    const no_seccomp: u8 = 100;

    fn run(self: Child, log: []u8) !Outcome {
        if (builtin.target.os.tag != .linux) return error.SkipZigTest;
        var fds: [2]fd_t = undefined;
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })));
        defer sys.closeFd(fds[0]);
        const pid = linux.fork();
        if (linux.errno(pid) != .SUCCESS) {
            sys.closeFd(fds[1]);
            return error.SkipZigTest;
        }
        if (pid == 0) {
            _ = linux.dup2(fds[1], 2);
            linux.exit_group(self.inChild());
        }
        sys.closeFd(fds[1]);
        var len: usize = 0;
        while (true) {
            var spill: [256]u8 = undefined;
            const room = if (len < log.len) log[len..] else &spill;
            const n = linux.read(fds[0], room.ptr, room.len);
            if (linux.errno(n) == .INTR) continue;
            if (linux.errno(n) != .SUCCESS or n == 0) break;
            if (len < log.len) len += n;
        }
        var status: i32 = undefined;
        while (true) switch (linux.errno(linux.waitpid(@intCast(pid), &status, 0))) {
            .SUCCESS => break,
            .INTR => continue,
            else => return error.TestUnexpectedResult,
        };
        // For the record: the test runner's output is where a reader looks.
        sys.writeAll(2, log[0..len]);
        const st: u32 = @bitCast(status);
        if (!linux.W.IFEXITED(st)) return error.TestUnexpectedResult;
        const code = linux.W.EXITSTATUS(st);
        if (code == no_seccomp) return error.SkipZigTest;
        if (code > refusals.len) return error.TestUnexpectedResult;
        return .{ .refused = if (code == 0) null else refusals[code - 1], .log = log[0..len] };
    }

    /// The child's side of `run`: its exit code.
    fn inChild(self: Child) u8 {
        if (self.deny) |deny| deny.install() catch return no_seccomp;
        self.decide() catch |e| return for (refusals, 1..) |known, code| {
            if (e == known) break @intCast(code);
        } else unreachable;
        return 0;
    }

    /// `check`, or its probe and verdict around a synthetic kernel answer.
    fn decide(self: Child) Error!void {
        if (self.without_features == 0 and !self.static_napi_inval) return check(self.needs);
        var uts: linux.utsname = undefined;
        var probe = try Probe.open(releaseOf(&uts));
        defer probe.close();
        probe.ring.features &= ~self.without_features;
        if (self.static_napi_inval) return probe.refuseNapi(self.needs.napi.?, .INVAL);
        try probe.require(self.needs);
    }
};

/// Runs `check` in a child whose seccomp filter answers EPERM to one io_uring
/// syscall, and requires the check to refuse with `IoUringBlocked`.
fn expectBlockedUnderSeccomp(denied: linux.SYS) !void {
    var log: [4096]u8 = undefined;
    const outcome = try (Child{ .deny = .{ .syscall = denied } }).run(&log);
    try std.testing.expectEqual(@as(?Error, error.IoUringBlocked), outcome.refused);
}

test "recv_bundle is decided by the bundle bit a worker ring reports" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    // A ring set up as a worker's: its features are what a worker would read.
    var params = std.mem.zeroInit(linux.io_uring_params, .{
        .flags = ring_flags | linux.IORING_SETUP_CQSIZE,
        .cq_entries = 128,
    });
    var ring = linux.IoUring.init_params(64, &params) catch |e| switch (e) {
        error.PermissionDenied, error.SystemOutdated => return error.SkipZigTest, // no io_uring here
        else => return e,
    };
    ring.deinit();
    const bundles = params.features & sys.IORING_FEAT_RECVSEND_BUNDLE != 0;
    var log: [4096]u8 = undefined;
    var outcome = try (Child{ .needs = .{ .recv_bundle = true } }).run(&log);
    try std.testing.expectEqual(@as(?Error, if (bundles) null else error.FeatureUnavailable), outcome.refused);

    // Every kernel CI boots has bundles (6.10), so the probe ring answers as
    // one before 6.10 would: its setup's features lack the bit, and every
    // other answer is this kernel's own.
    outcome = try (Child{ .needs = .{ .recv_bundle = true }, .without_features = sys.IORING_FEAT_RECVSEND_BUNDLE }).run(&log);
    try std.testing.expectEqual(@as(?Error, error.FeatureUnavailable), outcome.refused);
    try std.testing.expect(std.mem.find(u8, outcome.log, "recv_bundle") != null);
    // Nothing else is refused on that ring.
    outcome = try (Child{ .without_features = sys.IORING_FEAT_RECVSEND_BUNDLE }).run(&log);
    try std.testing.expectEqual(@as(?Error, null), outcome.refused);
}

test "a kernel whose rings lack IORING_FEAT_EXT_ARG is refused as below the floor, whatever the configuration" {
    // A draining worker bounds its wait with a timeout passed to
    // io_uring_enter (IORING_ENTER_EXT_ARG, Linux 5.11), unconditionally.
    var log: [4096]u8 = undefined;
    const outcome = try (Child{ .without_features = linux.IORING_FEAT_EXT_ARG }).run(&log);
    try std.testing.expectEqual(@as(?Error, error.KernelTooOld), outcome.refused);
    try std.testing.expect(std.mem.find(u8, outcome.log, "IORING_FEAT_EXT_ARG") != null);
}

test "napi_busy_poll is refused before any worker starts where the kernel refuses to register it" {
    var log: [4096]u8 = undefined;
    const napi: Needs = .{ .napi = .{ .busy_poll_us = 50 } };
    // A kernel built without CONFIG_NET_RX_BUSY_POLL answers EOPNOTSUPP
    // (io_uring/napi.h). A filter answers for it here, and only for that
    // opcode: the probe ring's setup, opcode list and NOP are this kernel's.
    const unsupported: Child.Deny = .{ .syscall = .io_uring_register, .register_op = .REGISTER_NAPI, .errno = .OPNOTSUPP };
    var outcome = try (Child{ .needs = napi, .deny = unsupported }).run(&log);
    try std.testing.expectEqual(@as(?Error, error.FeatureUnavailable), outcome.refused);
    try std.testing.expect(std.mem.find(u8, outcome.log, "napi_busy_poll") != null);
    try std.testing.expect(std.mem.find(u8, outcome.log, "CONFIG_NET_RX_BUSY_POLL") != null);
    // Nothing registers NAPI unless the knob is on.
    outcome = try (Child{ .deny = unsupported }).run(&log);
    try std.testing.expectEqual(@as(?Error, null), outcome.refused);

    // A kernel before 6.9 has no such opcode and answers EINVAL. It lacks
    // static tracking too, but the refusal names what is missing first.
    var before_6_9 = unsupported;
    before_6_9.errno = .INVAL;
    for ([_]config.NapiTracking{ .dynamic, .static }) |tracking| {
        outcome = try (Child{ .needs = .{ .napi = .{ .busy_poll_us = 50, .tracking = tracking } }, .deny = before_6_9 }).run(&log);
        try std.testing.expectEqual(@as(?Error, error.FeatureUnavailable), outcome.refused);
        try std.testing.expect(std.mem.find(u8, outcome.log, "napi_busy_poll") != null);
        try std.testing.expect(std.mem.find(u8, outcome.log, "Linux 6.9") != null);
        try std.testing.expect(std.mem.find(u8, outcome.log, "napi_tracking static") == null);
    }

    // A policy that refuses the registration is a block, not a missing feature.
    var blocked = unsupported;
    blocked.errno = .PERM;
    outcome = try (Child{ .needs = napi, .deny = blocked }).run(&log);
    try std.testing.expectEqual(@as(?Error, error.IoUringBlocked), outcome.refused);
}

test "a static NAPI diagnostic retry preserves its refusal's errno and cause" {
    var log: [4096]u8 = undefined;
    // Every other answer is this kernel's own, including the dynamic retry.
    // When dynamic succeeds, only static tracking is missing. Otherwise its
    // refusal must survive the original static EINVAL.
    const dynamic = try (Child{ .needs = .{ .napi = .{ .busy_poll_us = 50 } } }).run(&log);
    const napi: Needs.Napi = .{ .busy_poll_us = 50, .tracking = .static };
    var outcome = try (Child{ .needs = .{ .napi = napi }, .static_napi_inval = true }).run(&log);
    try std.testing.expectEqual(if (dynamic.refused == null) @as(?Error, error.FeatureUnavailable) else dynamic.refused, outcome.refused);
    try std.testing.expectEqual(dynamic.refused == null, std.mem.find(u8, outcome.log, "napi_tracking static") != null);
    if (dynamic.refused == null) try std.testing.expect(std.mem.find(u8, outcome.log, "Linux 6.13") != null);

    const cases = [_]struct { errno: linux.E, refused: Error, cause: []const u8 }{
        .{ .errno = .PERM, .refused = error.IoUringBlocked, .cause = "blocks NAPI registration" },
        .{ .errno = .ACCES, .refused = error.IoUringBlocked, .cause = "blocks NAPI registration" },
        .{ .errno = .NOSYS, .refused = error.IoUringMissing, .cause = "blocks NAPI registration" },
        .{ .errno = .NOMEM, .refused = error.IoUringSetupFailed, .cause = "failed on kernel" },
        .{ .errno = .INVAL, .refused = error.FeatureUnavailable, .cause = "lacks IORING_REGISTER_NAPI (Linux 6.9" },
        .{ .errno = .OPNOTSUPP, .refused = error.FeatureUnavailable, .cause = "built without CONFIG_NET_RX_BUSY_POLL" },
    };
    for (cases) |case| {
        outcome = try (Child{
            .needs = .{ .napi = napi },
            .static_napi_inval = true,
            .deny = .{ .syscall = .io_uring_register, .register_op = .REGISTER_NAPI, .errno = case.errno },
        }).run(&log);
        try std.testing.expectEqual(@as(?Error, case.refused), outcome.refused);
        try std.testing.expect(std.mem.find(u8, outcome.log, errnoName(case.errno)) != null);
        try std.testing.expect(std.mem.find(u8, outcome.log, case.cause) != null);
        try std.testing.expect(std.mem.find(u8, outcome.log, "napi_tracking static") == null);
        if (case.refused != error.FeatureUnavailable) {
            var errno_buf: [64]u8 = undefined;
            const errno = try std.mem.print(&errno_buf, "{s} (errno {d})", .{ errnoName(case.errno), @backingInt(case.errno) });
            try std.testing.expect(std.mem.find(u8, outcome.log, errno) != null);
        }
    }
}

test "napi_busy_poll and napi_tracking are refused where a worker ring's own registration is, and only there" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    var log: [4096]u8 = undefined;
    for ([_]config.NapiTracking{ .dynamic, .static }) |tracking| {
        // A ring set up as a worker's, registered as a worker registers it.
        var params = std.mem.zeroInit(linux.io_uring_params, .{
            .flags = ring_flags | linux.IORING_SETUP_CQSIZE,
            .cq_entries = 128,
        });
        var ring = linux.IoUring.init_params(64, &params) catch |e| switch (e) {
            error.PermissionDenied, error.SystemOutdated => return error.SkipZigTest, // no io_uring here
            else => return e,
        };
        const napi: Needs.Napi = .{ .busy_poll_us = 50, .prefer = true, .tracking = tracking };
        const worker = linux.errno(registerNapi(ring.fd, napi));
        const dynamic = linux.errno(registerNapi(ring.fd, .{ .busy_poll_us = 50, .prefer = true }));
        ring.deinit();

        const outcome = try (Child{ .needs = .{ .napi = napi } }).run(&log);
        if (worker == .SUCCESS) {
            try std.testing.expectEqual(@as(?Error, null), outcome.refused);
        } else {
            try std.testing.expectEqual(@as(?Error, error.FeatureUnavailable), outcome.refused);
            // Static tracking is 6.13 and NAPI 6.9: a kernel that takes
            // dynamic tracking, as the 6.12 floor does, lacks static alone.
            const knob = if (dynamic == .SUCCESS) "napi_tracking static" else "napi_busy_poll";
            try std.testing.expect(std.mem.find(u8, outcome.log, knob) != null);
        }
    }
}

test "a seccomp filter on io_uring_setup is refused as blocked" {
    try expectBlockedUnderSeccomp(.io_uring_setup);
}

test "a seccomp filter on io_uring_register is refused as blocked, not as an old kernel" {
    try expectBlockedUnderSeccomp(.io_uring_register);
}

test "a seccomp filter on io_uring_enter is refused before any worker starts" {
    try expectBlockedUnderSeccomp(.io_uring_enter);
}
