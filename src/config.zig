//! config.zig — configuration model and a small dependency-free parser.
//!
//! The format is line oriented: global directives at the top level, and one
//! `listen tcp|udp addr { ... }` block per virtual service.

const std = @import("std");
const sys = @import("sys.zig");
const Addr = sys.Addr;

pub const Proto = enum { tcp, udp };

pub const Balance = enum {
    /// Strict weighted round robin (smooth WRR), per worker.
    round_robin,
    /// Fewest active connections, globally.
    least_conn,
    /// Power of two choices: pick two at random, take the less loaded. Best
    /// default for a multi-worker shared-nothing proxy — near least_conn
    /// quality without the herd effect of every worker agreeing on a minimum.
    p2c,
    /// Consistent source-IP affinity via a precomputed rendezvous table.
    hash,
    random,
};

pub const ProxyProtocol = enum { none, v1, v2 };

pub const Server = struct {
    addr: Addr,
    weight: u16 = 1,
    /// `assign=off`: the server takes no new assignments (#179). Its existing
    /// flows and its health checks are unaffected. Part of the routing policy
    /// a live update may change.
    assign: bool = true,
    /// Address probed by the health checker (defaults to `addr`).
    check_addr: Addr = .{},
    /// Index into the flat global server table.
    gid: u16 = 0,
};

pub const Health = struct {
    enabled: bool = false,
    interval_ms: u32 = 3000,
    timeout_ms: u32 = 1000,
    rise: u8 = 2,
    fall: u8 = 3,
};

/// A UDP socket's send buffer when `sndbuf` is not set. UDP does not wait for
/// room (`udp.SEND_FLAGS`), so this is what absorbs a burst that the link takes
/// up more slowly than it comes. The kernel doubles it, up to twice
/// `net.core.wmem_max`, and charges a datagram of 1,200 bytes 2,304: room for
/// 455, where its own default has room for 92. Bursts of 512 at 1 Gbit/s were
/// then lost no more, where half had been. Under lasting overload a buffer is
/// only delay, here 45 ms at 100 Mbit/s; twice as much, twice that.
pub const udp_sndbuf = 512 * 1024;

pub const Listener = struct {
    id: u16 = 0,
    /// The line of its `listen` directive, for messages; 0 when not parsed.
    line: u32 = 0,
    proto: Proto = .tcp,
    addr: Addr = .{},
    servers: []Server = &.{},
    /// UDP only: source ports the listener may use or keep, over all workers
    /// (`reuse.PortLimit`); null for no limit.
    max_source_ports: ?u32 = null,
    /// UDP only: new flows a second that one client network may open
    /// (`net_limit.zig`); null for a share of what the ports sustain, 0 for
    /// no limit and no count.
    net_new_flows: ?u32 = null,
    /// Whether a new flow beyond that is refused, or only counted.
    net_new_flows_refuse: bool = false,

    balance: Balance = .p2c,
    proxy_protocol: ProxyProtocol = .none,

    // TCP
    backlog: u32 = 8192,
    nodelay: bool = true,
    keepalive: bool = false,
    defer_accept: u32 = 0,
    fastopen: u32 = 0,
    half_close: bool = true,
    connect_timeout_ms: u32 = 2000,
    retries: u8 = 2,

    // Shared
    idle_timeout_ms: u32 = 600_000,
    /// Per-direction queue high-water mark. Above it we stop reading from the
    /// source so a slow destination cannot monopolise the buffer pool.
    recv_high: u32 = 512 * 1024,
    /// Coalesced writes at or above this size use SENDMSG_ZC / SEND_ZC.
    /// 0 disables zero-copy transmit.
    zerocopy_min: u32 = 0,
    rcvbuf: u32 = 0,
    /// Null when the block does not say: `sendBuffer`.
    sndbuf: ?u32 = null,
    /// TCP_NOTSENT_LOWAT: cap unsent bytes queued in the socket, so a bulk
    /// stream cannot build a deep buffer ahead of interactive traffic.
    notsent_lowat: u32 = 0,
    transparent: bool = false,

    health: Health = .{},

    /// What SO_SNDBUF is asked on the listener's sockets and its flows'
    /// upstream sockets; 0 leaves the kernel's default.
    pub fn sendBuffer(self: *const Listener) u32 {
        return self.sndbuf orelse if (self.proto == .udp) udp_sndbuf else 0;
    }

    /// Identity shared by the plan and health reports. Port zero
    /// requests a separate ephemeral port per bind, so identify that
    /// directive by its one-based position, not a made-up bound port.
    pub fn label(self: *const Listener, buf: *[64]u8) []const u8 {
        const addr = self.addr.str(buf);
        if (self.addr.port != 0) return addr;
        const suffix = std.mem.print(buf[addr.len..], "#{d}", .{self.id + 1}) catch unreachable;
        return buf[0 .. addr.len + suffix.len];
    }

    pub fn totalWeight(self: *const Listener) u32 {
        var t: u32 = 0;
        for (self.servers) |s| t += s.weight;
        return t;
    }
};

pub const SteerMode = enum { none, cpu };
pub const NapiTracking = enum { dynamic, static };

pub const Config = struct {
    arena: std.heap.ArenaAllocator,

    workers: u32 = 0, // 0 = one per online CPU
    affinity: bool = true,
    /// Size the process's fd table for `max_conns` before any thread exists.
    /// The kernel grows the table by doubling and, once the process has more
    /// than one thread, every doubling waits out an RCU grace period: 12-17 ms
    /// on the CI runners, six times in a fresh proxy's first 1024 connections
    /// (issue #52, ADR-0022). Off only for the A/B that measured it.
    presize_fds: bool = true,
    /// `SO_ATTACH_REUSEPORT_CBPF` steering — ADR-0016. `cpu` attaches a classic
    /// BPF program returning `raw_smp_processor_id()`, so the kernel hands each
    /// connection to the worker already running on the core that took the NIC
    /// interrupt, instead of hashing the 4-tuple across the group.
    ///
    /// Off by default, and it is an opt-in rather than a default because it is
    /// only ever right on a box whose receive interrupts have been pinned to
    /// cores 0..workers-1. Nothing here can check that, and where it does not
    /// hold, steering is worse than hashing rather than merely useless. Its
    /// other two preconditions — `affinity on`, and no more workers than CPUs —
    /// this process CAN check, and `Workers` refuses to start without them.
    reuseport_steer: SteerMode = .none,
    max_conns: u32 = 65536,
    /// Number of relay buffers per worker.
    buffers: u32 = 8192,
    buffer_size: u32 = 32 * 1024,
    sq_entries: u16 = 4096,
    tick_ms: u32 = 250,
    /// `IORING_REGISTER_NAPI`, Linux 6.9+: with nothing to complete, a worker's
    /// `io_uring_enter` spends up to this many microseconds polling the NIC
    /// queues its sockets were last seen on before it sleeps on the interrupt.
    /// CPU for latency. 0 is off, and off is the default because measured
    /// (2026-08-31) it costs 23-29% of per-core efficiency and buys p99 only
    /// near the interrupt turnaround - ADR-0011's bar is unmet. See ADR-0016.
    napi_busy_poll_us: u32 = 0,
    /// With `napi_busy_poll`: keep a polled queue's interrupt masked after the
    /// poll and re-arm it from the device's `gro_flush_timeout` timer instead.
    /// The kernel only honours that where `napi_defer_hard_irqs` and
    /// `gro_flush_timeout` are both non-zero on the device (`busy_poll_stop`,
    /// net/core/dev.c); with either at zero it changes nothing.
    napi_prefer_busy_poll: bool = false,
    /// With `napi_busy_poll`: who maintains the list of NAPI instances the
    /// busy poll visits. `dynamic` (Linux 6.9, the default) has the kernel
    /// re-learn an id on every poll arm, so the polled set depends on traffic
    /// history. Ids are meant to expire after 60 s unseen, but before
    /// `9c151648780d` (6.12.115, 6.18.60, 7.2.14) they never did. `static`
    /// (`IO_URING_NAPI_TRACKING_STATIC`, Linux 6.13) has the worker register
    /// ids itself — probed with `SO_INCOMING_NAPI_ID` on every accept and
    /// upstream connect — and the poll loop itself is identical. On a
    /// pre-6.13 kernel startup fails loudly rather than falling back
    /// silently (issue #47). The default stays `dynamic`: `static` needs
    /// 6.13, above the 6.12 floor, and defaults do not depend on the kernel
    /// (ADR-0027).
    napi_tracking: NapiTracking = .dynamic,
    /// `IORING_RECVSEND_BUNDLE` (Linux 6.10) on the TCP multishot receives:
    /// one completion may span multiple provided buffers — one recvmsg call
    /// and one CQE where the current path pays one per 32 KiB buffer. Off by
    /// default, as measured in ADR-0020; on a kernel without
    /// `IORING_FEAT_RECVSEND_BUNDLE` startup fails loudly rather than
    /// falling back silently.
    recv_bundle: bool = false,
    /// How long established connections may keep running after SIGTERM.
    drain_timeout_ms: u32 = 10_000,
    /// `stop_timeout` (#191): the longest the process lives past the first
    /// stop request, whatever its threads do (stop_deadline.zig).
    stop_timeout_ms: u64 = defaultStopTimeout(10_000),
    /// `start_wait` (#191): how long a start waits, holding its claims, for a
    /// socket still bound to one of its endpoints to leave (claim.zig).
    start_wait_ms: u32 = 1_000,
    /// `udp_reuse_after` (#187): how long a UDP source port is silent before
    /// it carries another flow; null for the default (`reuse.afterMs`).
    udp_reuse_after_ms: ?u32 = null,
    /// `udp_reuse_dir`: where the last use of each port is kept for the next
    /// run, a directory on tmpfs (reuse.zig).
    udp_reuse_dir: []const u8 = "/dev/shm",
    stats: ?Addr = null,
    /// `policy_socket <absolute path>` (#179): opt-in. A Unix datagram socket
    /// through which `zl4 --update` submits a routing-policy update. Empty:
    /// no update path, as before.
    policy_socket: []const u8 = "",
    /// The level the file's `log` directive asks for; null without one.
    /// Applied by the start only, never by parsing.
    log_level: ?sys.Level = null,
    listeners: []Listener = &.{},
    /// Flat view of every server across every listener (health checker input).
    servers: []Server = &.{},

    pub fn deinit(self: *Config) void {
        self.arena.deinit();
    }
};

/// `stop_timeout` when the file does not set it: the drain as documented, the
/// workers' 2 s to settle after it, and 3 s for everything else, so that the
/// deadline cuts only what is past both. The owner confirmed the value on
/// 2026-12-22 (#191). Nothing else knows it.
pub fn defaultStopTimeout(drain_timeout_ms: u32) u64 {
    return @as(u64, drain_timeout_ms) + 5_000;
}

// ---------------------------------------------------------------------------
// scalar parsers
// ---------------------------------------------------------------------------

pub const ParseError = error{ BadValue, BadSyntax, TooMany, OutOfMemory, BadAddress };

pub fn parseBool(txt: []const u8) ParseError!bool {
    if (eqAny(txt, &.{ "on", "yes", "true", "1", "enable", "enabled" })) return true;
    if (eqAny(txt, &.{ "off", "no", "false", "0", "disable", "disabled" })) return false;
    return error.BadValue;
}

fn eqAny(txt: []const u8, set: []const []const u8) bool {
    for (set) |s| if (std.mem.eql(u8, txt, s)) return true;
    return false;
}

/// A value its field cannot hold is refused with this (#174, #179): the
/// unit's product past 2^64 - 1, or a number too large for the field.
/// Unchecked, either is illegal behaviour, whose result no build defines.
fn outOfRange(txt: []const u8, comptime limit: []const u8) error{BadValue} {
    sys.err("value '{s}' is out of range" ++ limit, .{txt});
    return error.BadValue;
}

/// `4096`, `64k`, `2M`, `1g`; a product past 2^64 - 1 is refused.
pub fn parseSize(txt: []const u8) ParseError!u64 {
    if (txt.len == 0) return error.BadValue;
    var mul: u64 = 1;
    var end = txt.len;
    switch (txt[txt.len - 1]) {
        'k', 'K' => {
            mul = 1024;
            end -= 1;
        },
        'm', 'M' => {
            mul = 1024 * 1024;
            end -= 1;
        },
        'g', 'G' => {
            mul = 1024 * 1024 * 1024;
            end -= 1;
        },
        else => {},
    }
    const n = std.fmt.parseInt(u64, txt[0..end], 10) catch return error.BadValue;
    return std.math.mul(u64, n, mul) catch return outOfRange(txt, ": more than 18446744073709551615");
}

/// `500ms`, `30s`, `5m`, `1h`, bare number = seconds; milliseconds past
/// 2^64 - 1 are refused.
pub fn parseDuration(txt: []const u8) ParseError!u64 {
    if (txt.len == 0) return error.BadValue;
    var mul: u64 = 1000;
    var end = txt.len;
    if (std.mem.endsWith(u8, txt, "ms")) {
        mul = 1;
        end -= 2;
    } else switch (txt[txt.len - 1]) {
        's' => {
            mul = 1000;
            end -= 1;
        },
        'm' => {
            mul = 60 * 1000;
            end -= 1;
        },
        'h' => {
            mul = 3600 * 1000;
            end -= 1;
        },
        else => {},
    }
    const n = std.fmt.parseInt(u64, txt[0..end], 10) catch return error.BadValue;
    return std.math.mul(u64, n, mul) catch return outOfRange(txt, ": more than 18446744073709551615 ms");
}

fn parseU32(txt: []const u8) ParseError!u32 {
    return std.math.cast(u32, try parseSize(txt)) orelse return outOfRange(txt, ": at most 4294967295");
}

/// A size for a u16 or u8 field.
fn parseSmall(comptime T: type, txt: []const u8) ParseError!T {
    const limit = switch (T) {
        u16 => ": at most 65535",
        u8 => ": at most 255",
        else => @compileError("parseSmall: u16 or u8"),
    };
    return std.math.cast(T, try parseSize(txt)) orelse return outOfRange(txt, limit);
}

/// A duration for a field holding milliseconds in a u32: at most 49.7 days.
fn parseMillis(txt: []const u8) ParseError!u32 {
    return std.math.cast(u32, try parseDuration(txt)) orelse return outOfRange(txt, ": at most 4294967295 ms");
}

/// A duration for a field holding whole seconds in a u32; a fraction of a
/// second is dropped, as before.
fn parseSeconds(txt: []const u8) ParseError!u32 {
    return std.math.cast(u32, try parseDuration(txt) / 1000) orelse return outOfRange(txt, ": at most 4294967295 s");
}

/// `50us`, or a bare number of microseconds: the kernel's own unit for
/// `busy_poll_to`, and finer than `parseDuration` resolves.
fn parseMicros(txt: []const u8) ParseError!u32 {
    const digits = if (std.mem.endsWith(u8, txt, "us")) txt[0 .. txt.len - 2] else txt;
    return std.fmt.parseInt(u32, digits, 10) catch error.BadValue;
}

// ---------------------------------------------------------------------------
// tokenizer
// ---------------------------------------------------------------------------

const Lexer = struct {
    text: []const u8,
    pos: usize = 0,
    line: u32 = 1,

    fn next(self: *Lexer) ?[]const u8 {
        while (self.pos < self.text.len) {
            const c = self.text[self.pos];
            if (c == '\n') {
                self.line += 1;
                self.pos += 1;
                continue;
            }
            if (c == ' ' or c == '\t' or c == '\r' or c == ';' or c == ',') {
                self.pos += 1;
                continue;
            }
            if (c == '#') {
                while (self.pos < self.text.len and self.text[self.pos] != '\n') self.pos += 1;
                continue;
            }
            if (c == '{' or c == '}') {
                self.pos += 1;
                return self.text[self.pos - 1 ..][0..1];
            }
            const start = self.pos;
            while (self.pos < self.text.len) : (self.pos += 1) {
                const d = self.text[self.pos];
                if (d == ' ' or d == '\t' or d == '\r' or d == '\n' or
                    d == '#' or d == '{' or d == '}' or d == ';' or d == ',') break;
            }
            return self.text[start..self.pos];
        }
        return null;
    }
};

pub const MAX_LISTENERS_HINT = 256;
const MAX_LISTENERS = MAX_LISTENERS_HINT;
pub const MAX_SERVERS = 4096;
pub const max_reuse_dir = 1024;

// ---------------------------------------------------------------------------
// parser
// ---------------------------------------------------------------------------

pub fn parse(gpa: std.mem.Allocator, text: []const u8) ParseError!Config {
    var cfg = Config{ .arena = std.heap.ArenaAllocator.init(gpa) };
    errdefer cfg.arena.deinit();
    const alloc = cfg.arena.allocator();

    var listeners = try alloc.alloc(Listener, MAX_LISTENERS);
    var nlisteners: usize = 0;
    var servers = try alloc.alloc(Server, MAX_SERVERS);
    var nservers: usize = 0;
    var gid: u16 = 0;
    var stop_timeout: ?u32 = null;

    var lx = Lexer{ .text = text };

    while (lx.next()) |tok| {
        if (std.mem.eql(u8, tok, "listen")) {
            const listen_line = lx.line;
            if (nlisteners == MAX_LISTENERS) return error.TooMany;
            const proto_txt = lx.next() orelse return error.BadSyntax;
            const addr_txt = lx.next() orelse return error.BadSyntax;
            const open = lx.next() orelse return error.BadSyntax;
            if (!std.mem.eql(u8, open, "{")) return error.BadSyntax;

            var l = Listener{ .id = @intCast(nlisteners), .line = listen_line };
            l.proto = if (std.mem.eql(u8, proto_txt, "tcp"))
                .tcp
            else if (std.mem.eql(u8, proto_txt, "udp"))
                .udp
            else
                return error.BadSyntax;
            l.addr = Addr.parse(addr_txt) catch return error.BadAddress;
            if (l.proto == .udp) {
                l.idle_timeout_ms = 60_000;
                l.recv_high = 256 * 1024;
            }

            const first_server = nservers;
            try parseListenerBlock(&lx, &l, servers, &nservers, &gid);
            l.servers = servers[first_server..nservers];
            if (l.servers.len == 0) {
                sys.err("listen block on line {d} has no servers", .{lx.line});
                return error.BadSyntax;
            }
            listeners[nlisteners] = l;
            nlisteners += 1;
            continue;
        }

        const val = lx.next() orelse return error.BadSyntax;
        if (std.mem.eql(u8, tok, "workers")) {
            cfg.workers = if (std.mem.eql(u8, val, "auto")) 0 else try parseU32(val);
        } else if (std.mem.eql(u8, tok, "affinity")) {
            cfg.affinity = try parseBool(val);
        } else if (std.mem.eql(u8, tok, "presize_fds")) {
            cfg.presize_fds = try parseBool(val);
        } else if (std.mem.eql(u8, tok, "reuseport_steer")) {
            cfg.reuseport_steer = if (std.mem.eql(u8, val, "cpu"))
                .cpu
            else if (std.mem.eql(u8, val, "none"))
                .none
            else
                return error.BadValue;
        } else if (std.mem.eql(u8, tok, "max_conns")) {
            cfg.max_conns = try parseU32(val);
        } else if (std.mem.eql(u8, tok, "buffers")) {
            cfg.buffers = try parseU32(val);
        } else if (std.mem.eql(u8, tok, "buffer_size")) {
            cfg.buffer_size = try parseU32(val);
        } else if (std.mem.eql(u8, tok, "sq_entries")) {
            cfg.sq_entries = try parseSmall(u16, val);
        } else if (std.mem.eql(u8, tok, "tick")) {
            cfg.tick_ms = try parseMillis(val);
        } else if (std.mem.eql(u8, tok, "napi_busy_poll")) {
            cfg.napi_busy_poll_us = try parseMicros(val);
        } else if (std.mem.eql(u8, tok, "napi_prefer_busy_poll")) {
            cfg.napi_prefer_busy_poll = try parseBool(val);
        } else if (std.mem.eql(u8, tok, "napi_tracking")) {
            cfg.napi_tracking = if (std.mem.eql(u8, val, "static"))
                .static
            else if (std.mem.eql(u8, val, "dynamic"))
                .dynamic
            else
                return error.BadValue;
        } else if (std.mem.eql(u8, tok, "recv_bundle")) {
            cfg.recv_bundle = try parseBool(val);
        } else if (std.mem.eql(u8, tok, "drain_timeout")) {
            cfg.drain_timeout_ms = try parseMillis(val);
        } else if (std.mem.eql(u8, tok, "stop_timeout")) {
            stop_timeout = try parseMillis(val);
        } else if (std.mem.eql(u8, tok, "start_wait")) {
            cfg.start_wait_ms = try parseMillis(val);
        } else if (std.mem.eql(u8, tok, "udp_reuse_after")) {
            cfg.udp_reuse_after_ms = try parseMillis(val);
        } else if (std.mem.eql(u8, tok, "udp_reuse_dir")) {
            if (val.len > max_reuse_dir or val[0] != '/') return error.BadValue;
            cfg.udp_reuse_dir = try alloc.dupe(u8, val);
        } else if (std.mem.eql(u8, tok, "stats")) {
            cfg.stats = Addr.parse(val) catch return error.BadAddress;
        } else if (std.mem.eql(u8, tok, "policy_socket")) {
            if (val.len == 0 or val.len >= 108 or val[0] != '/') return error.BadValue;
            cfg.policy_socket = try alloc.dupe(u8, val);
        } else if (std.mem.eql(u8, tok, "log")) {
            // Recorded, never applied here: a policy update parses a
            // candidate on a serving process, whose workers read the level
            // (#179). The start applies it (main.zig).
            cfg.log_level = if (std.mem.eql(u8, val, "debug"))
                .debug
            else if (std.mem.eql(u8, val, "info"))
                .info
            else if (std.mem.eql(u8, val, "warn"))
                .warn
            else
                .err;
        } else {
            sys.err("unknown directive '{s}' near line {d}", .{ tok, lx.line });
            return error.BadSyntax;
        }
    }

    cfg.stop_timeout_ms = stop_timeout orelse defaultStopTimeout(cfg.drain_timeout_ms);
    cfg.listeners = listeners[0..nlisteners];
    cfg.servers = servers[0..nservers];
    try validate(&cfg);
    return cfg;
}

fn parseListenerBlock(
    lx: *Lexer,
    l: *Listener,
    servers: []Server,
    nservers: *usize,
    gid: *u16,
) ParseError!void {
    while (lx.next()) |tok| {
        if (std.mem.eql(u8, tok, "}")) return;

        if (std.mem.eql(u8, tok, "server")) {
            if (nservers.* == MAX_SERVERS) return error.TooMany;
            const addr_txt = lx.next() orelse return error.BadSyntax;
            var s = Server{ .addr = Addr.parse(addr_txt) catch return error.BadAddress, .gid = gid.* };
            s.check_addr = s.addr;
            // optional key=value attributes
            while (lx.pos < lx.text.len) {
                const save = lx.pos;
                const save_line = lx.line;
                const attr = lx.next() orelse break;
                if (std.mem.findScalar(u8, attr, '=')) |eq| {
                    const key = attr[0..eq];
                    const value = attr[eq + 1 ..];
                    if (std.mem.eql(u8, key, "weight")) {
                        s.weight = try parseSmall(u16, value);
                        if (s.weight == 0) s.weight = 1;
                    } else if (std.mem.eql(u8, key, "assign")) {
                        s.assign = try parseBool(value);
                    } else if (std.mem.eql(u8, key, "check")) {
                        s.check_addr = Addr.parse(value) catch return error.BadAddress;
                    } else {
                        return error.BadSyntax;
                    }
                } else {
                    lx.pos = save;
                    lx.line = save_line;
                    break;
                }
            }
            servers[nservers.*] = s;
            nservers.* += 1;
            gid.* += 1;
            continue;
        }

        const val = lx.next() orelse return error.BadSyntax;
        if (std.mem.eql(u8, tok, "balance")) {
            l.balance = if (std.mem.eql(u8, val, "round_robin") or std.mem.eql(u8, val, "rr"))
                .round_robin
            else if (std.mem.eql(u8, val, "least_conn"))
                .least_conn
            else if (std.mem.eql(u8, val, "p2c"))
                .p2c
            else if (std.mem.eql(u8, val, "hash") or std.mem.eql(u8, val, "source"))
                .hash
            else if (std.mem.eql(u8, val, "random"))
                .random
            else
                return error.BadValue;
        } else if (std.mem.eql(u8, tok, "proxy_protocol")) {
            l.proxy_protocol = if (std.mem.eql(u8, val, "v1"))
                .v1
            else if (std.mem.eql(u8, val, "v2"))
                .v2
            else if (try parseBool(val))
                .v2
            else
                .none;
        } else if (std.mem.eql(u8, tok, "backlog")) {
            l.backlog = try parseU32(val);
        } else if (std.mem.eql(u8, tok, "nodelay")) {
            l.nodelay = try parseBool(val);
        } else if (std.mem.eql(u8, tok, "keepalive")) {
            l.keepalive = try parseBool(val);
        } else if (std.mem.eql(u8, tok, "defer_accept")) {
            l.defer_accept = try parseSeconds(val);
        } else if (std.mem.eql(u8, tok, "fastopen")) {
            l.fastopen = try parseU32(val);
        } else if (std.mem.eql(u8, tok, "half_close")) {
            l.half_close = try parseBool(val);
        } else if (std.mem.eql(u8, tok, "connect_timeout")) {
            l.connect_timeout_ms = try parseMillis(val);
        } else if (std.mem.eql(u8, tok, "retries")) {
            l.retries = try parseSmall(u8, val);
        } else if (std.mem.eql(u8, tok, "idle_timeout")) {
            l.idle_timeout_ms = try parseMillis(val);
        } else if (std.mem.eql(u8, tok, "recv_high")) {
            l.recv_high = try parseU32(val);
        } else if (std.mem.eql(u8, tok, "max_source_ports")) {
            l.max_source_ports = try parseU32(val);
        } else if (std.mem.eql(u8, tok, "net_new_flows")) {
            l.net_new_flows = try parseU32(val);
        } else if (std.mem.eql(u8, tok, "net_new_flows_refuse")) {
            l.net_new_flows_refuse = try parseBool(val);
        } else if (std.mem.eql(u8, tok, "zerocopy_min")) {
            l.zerocopy_min = try parseU32(val);
        } else if (std.mem.eql(u8, tok, "rcvbuf")) {
            l.rcvbuf = try parseU32(val);
        } else if (std.mem.eql(u8, tok, "sndbuf")) {
            l.sndbuf = try parseU32(val);
        } else if (std.mem.eql(u8, tok, "notsent_lowat")) {
            l.notsent_lowat = try parseU32(val);
        } else if (std.mem.eql(u8, tok, "transparent")) {
            l.transparent = try parseBool(val);
        } else if (std.mem.eql(u8, tok, "health")) {
            l.health.enabled = try parseBool(val);
        } else if (std.mem.eql(u8, tok, "health_interval")) {
            l.health.interval_ms = try parseMillis(val);
            l.health.enabled = true;
        } else if (std.mem.eql(u8, tok, "health_timeout")) {
            l.health.timeout_ms = try parseMillis(val);
        } else if (std.mem.eql(u8, tok, "health_rise")) {
            l.health.rise = try parseSmall(u8, val);
        } else if (std.mem.eql(u8, tok, "health_fall")) {
            l.health.fall = try parseSmall(u8, val);
        } else {
            sys.err("unknown directive '{s}' in listen block near line {d}", .{ tok, lx.line });
            return error.BadSyntax;
        }
    }
    return error.BadSyntax; // unterminated block
}

fn validate(cfg: *Config) ParseError!void {
    if (cfg.listeners.len == 0) {
        sys.err("configuration defines no listeners", .{});
        return error.BadSyntax;
    }
    if (cfg.buffer_size < 1024) cfg.buffer_size = 1024;
    if (cfg.buffer_size > 1 << 20) cfg.buffer_size = 1 << 20;
    // The buffer ring must be a power of two, at most 32768 entries.
    cfg.buffers = std.math.ceilPowerOfTwo(u32, @max(cfg.buffers, 64)) catch 8192;
    if (cfg.buffers > 32768) cfg.buffers = 32768;
    cfg.sq_entries = std.math.ceilPowerOfTwo(u16, @max(cfg.sq_entries, 128)) catch 4096;
    if (cfg.max_conns < 16) cfg.max_conns = 16;
    if (cfg.tick_ms < 10) cfg.tick_ms = 10;
    // Refused rather than ignored: the kernel would accept the flag with no
    // poll to apply it to, and a knob that silently did nothing is the failure
    // this repo keeps meeting.
    if (cfg.napi_prefer_busy_poll and cfg.napi_busy_poll_us == 0) {
        sys.err("napi_prefer_busy_poll needs napi_busy_poll: there is no poll to prefer", .{});
        return error.BadValue;
    }
    if (cfg.napi_tracking == .static and cfg.napi_busy_poll_us == 0) {
        sys.err("napi_tracking static needs napi_busy_poll: there is no poll to feed", .{});
        return error.BadValue;
    }
    for (cfg.listeners) |*l| {
        // Refused rather than sent wrong. The specification (2026-04-27)
        // puts the header in front of the payload in every datagram. zl4
        // sent it once per session, as a datagram of its own, and a receiver
        // that follows the specification then drops every datagram.
        if (l.proto == .udp and l.proxy_protocol != .none) {
            var addr: [64]u8 = undefined;
            sys.err("proxy_protocol is not supported on a UDP listener (listen udp {s}): the specification requires the header in front of the payload in every datagram, and zl4 does not send that yet. Remove proxy_protocol from this block", .{l.addr.str(&addr)});
            return error.BadValue;
        }
        if (l.recv_high < cfg.buffer_size * 2) l.recv_high = cfg.buffer_size * 2;
        if (l.retries > l.servers.len) l.retries = @intCast(l.servers.len);
    }
    return;
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

test "sndbuf: a UDP listener asks for a buffer that takes up bursts, unless its block says otherwise" {
    var cfg = try parse(std.testing.allocator, "listen udp :1 { server 127.0.0.1:2 }\nlisten udp :3 { sndbuf 0 server 127.0.0.1:2 }\n" ++
        "listen udp :4 { sndbuf 64k server 127.0.0.1:2 }\nlisten tcp :5 { server 127.0.0.1:2 }\nlisten tcp :6 { sndbuf 64k server 127.0.0.1:2 }");
    defer cfg.deinit();
    for (cfg.listeners, [_]u32{ udp_sndbuf, 0, 65536, 0, 65536 }) |*l, want| try std.testing.expectEqual(want, l.sendBuffer());
}

test "parse a full config" {
    const text =
        \\workers 4
        \\max_conns 100k
        \\buffer_size 64k
        \\stats 127.0.0.1:9600
        \\napi_busy_poll 50us
        \\napi_tracking static
        \\recv_bundle on
        \\presize_fds off
        \\
        \\listen tcp 0.0.0.0:8080 {
        \\  balance p2c
        \\  proxy_protocol v2
        \\  connect_timeout 500ms
        \\  server 10.0.0.1:80 weight=3
        \\  server 10.0.0.2:80
        \\}
        \\listen udp [::]:5300 {
        \\  balance hash
        \\  idle_timeout 30s
        \\  server 10.0.0.9:53
        \\}
    ;
    var cfg = try parse(std.testing.allocator, text);
    defer cfg.deinit();
    try std.testing.expectEqual(@as(u32, 4), cfg.workers);
    try std.testing.expectEqual(@as(u32, 100 * 1024), cfg.max_conns);
    try std.testing.expectEqual(@as(u32, 50), cfg.napi_busy_poll_us);
    try std.testing.expect(!cfg.napi_prefer_busy_poll);
    try std.testing.expectEqual(NapiTracking.static, cfg.napi_tracking);
    try std.testing.expect(cfg.recv_bundle);
    try std.testing.expect(!cfg.presize_fds);
    try std.testing.expectEqual(@as(usize, 2), cfg.listeners.len);
    try std.testing.expectEqual(@as(usize, 2), cfg.listeners[0].servers.len);
    try std.testing.expectEqual(@as(u16, 3), cfg.listeners[0].servers[0].weight);
    try std.testing.expectEqual(ProxyProtocol.v2, cfg.listeners[0].proxy_protocol);
    try std.testing.expectEqual(@as(u32, 500), cfg.listeners[0].connect_timeout_ms);
    try std.testing.expectEqual(Proto.udp, cfg.listeners[1].proto);
    try std.testing.expectEqual(@as(u32, 30_000), cfg.listeners[1].idle_timeout_ms);
    try std.testing.expectEqual(@as(usize, 3), cfg.servers.len);
}

test "max_source_ports is its listener's, and there is no limit unless it is set" {
    var cfg = try parse(std.testing.allocator, "listen udp :53 { max_source_ports 4k server 10.0.0.1:1 }\nlisten udp :54 { server 10.0.0.1:1 }");
    defer cfg.deinit();
    try std.testing.expectEqual(@as(?u32, 4096), cfg.listeners[0].max_source_ports);
    try std.testing.expectEqual(@as(?u32, null), cfg.listeners[1].max_source_ports);
    try std.testing.expectError(error.BadValue, parse(std.testing.allocator, "listen udp :53 { max_source_ports 4294967296 server 10.0.0.1:1 }"));
}

test "net_new_flows counts unless its block says refuse" {
    var cfg = try parse(std.testing.allocator, "listen udp :53 { server 10.0.0.1:1 }\nlisten udp :54 { net_new_flows 200 net_new_flows_refuse on server 10.0.0.1:1 }\nlisten udp :55 { net_new_flows 0 server 10.0.0.1:1 }");
    defer cfg.deinit();
    for (cfg.listeners, [_]?u32{ null, 200, 0 }, [_]bool{ false, true, false }) |*l, n, refuse| {
        try std.testing.expectEqual(n, l.net_new_flows);
        try std.testing.expectEqual(refuse, l.net_new_flows_refuse);
    }
}

test "scalar parsers" {
    try std.testing.expectEqual(@as(u64, 18446744073709550592), try parseSize("18014398509481983k"));
    try std.testing.expectEqual(@as(u64, 65536), try parseSize("64k"));
    try std.testing.expectEqual(@as(u64, 1500), try parseDuration("1500ms"));
    try std.testing.expectEqual(@as(u64, 90_000), try parseDuration("90s"));
    try std.testing.expectEqual(@as(u64, 120_000), try parseDuration("2m"));
    try std.testing.expect(try parseBool("on"));
    try std.testing.expect(!try parseBool("off"));
    try std.testing.expectEqual(@as(u32, 50), try parseMicros("50us"));
    try std.testing.expectEqual(@as(u32, 200), try parseMicros("200"));
    try std.testing.expectError(error.BadValue, parseMicros("50ms"));
}

// A value the field cannot hold is BadValue (#174, #179). Unchecked, the
// multiplication or narrowing is illegal behaviour: a checked build stops,
// and what an unchecked build reads is undefined. The largest values that
// fit are kept exact, and an explicit `weight=0` is still read as 1.
test "a duration or size out of its field's range is refused, and the largest that fits is kept exact" {
    const t = std.testing;
    for ([_][]const u8{
        // 2^32 ms or more, for a u32 of milliseconds
        "tick 4294967296ms\nlisten udp :1 { server 127.0.0.1:2 }",
        "drain_timeout 4294967296ms\nlisten udp :1 { server 127.0.0.1:2 }",
        "drain_timeout 4294968296ms\nlisten udp :1 { server 127.0.0.1:2 }",
        "listen tcp :1 { connect_timeout 4294967296ms server 127.0.0.1:2 }",
        "listen udp :1 { idle_timeout 4295027296ms server 127.0.0.1:2 }",
        "listen tcp :1 { health_interval 4294967296ms server 127.0.0.1:2 }",
        "listen tcp :1 { health_timeout 4294967296ms server 127.0.0.1:2 }",
        "listen tcp :1 { defer_accept 4294967296s server 127.0.0.1:2 }",
        // a number times its unit past 2^64 - 1
        "drain_timeout 18446744073709551615h\nlisten udp :1 { server 127.0.0.1:2 }",
        "drain_timeout 2305843009213693953s\nlisten udp :1 { server 127.0.0.1:2 }",
        "max_conns 18014398509481984k\nlisten udp :1 { server 127.0.0.1:2 }",
        "buffers 17179869184g\nlisten udp :1 { server 127.0.0.1:2 }",
        "listen udp :1 { server 127.0.0.1:2 weight=18014398509481984k }",
        "listen udp :1 { recv_high 18014398509481984k server 127.0.0.1:2 }",
    }) |text| {
        if (parse(t.allocator, text)) |parsed| {
            var bad = parsed;
            bad.deinit();
            std.debug.print("accepted:\n{s}\n", .{text});
            return error.TestUnexpectedResult;
        } else |e| try t.expectEqual(error.BadValue, e);
    }
    var top = try parse(t.allocator,
        \\drain_timeout 4294967295ms
        \\listen tcp :1 {
        \\  connect_timeout 4294967295ms
        \\  idle_timeout 4294967295ms
        \\  defer_accept 4294967295s
        \\  server 127.0.0.1:2 weight=65535
        \\  server 127.0.0.1:3 weight=0
        \\}
    );
    defer top.deinit();
    try t.expectEqual(@as(u32, 4294967295), top.drain_timeout_ms);
    const l = top.listeners[0];
    try t.expectEqual(@as(u32, 4294967295), l.connect_timeout_ms);
    try t.expectEqual(@as(u32, 4294967295), l.idle_timeout_ms);
    try t.expectEqual(@as(u32, 4294967295), l.defer_accept);
    try t.expectEqual(@as(u16, 65535), l.servers[0].weight);
    try t.expectEqual(@as(u16, 1), l.servers[1].weight);
}

test "stop_timeout follows drain_timeout unless the file sets it, wherever it does" {
    const t = std.testing;
    const listen = "listen udp :1 { server 127.0.0.1:2 }\n";
    for ([_]struct { text: []const u8, stop: u64, wait: u32 }{
        .{ .text = listen, .stop = defaultStopTimeout(10_000), .wait = 1_000 },
        .{ .text = "drain_timeout 0\nstart_wait 0\n" ++ listen, .stop = defaultStopTimeout(0), .wait = 0 },
        .{ .text = "stop_timeout 40s\ndrain_timeout 30s\nstart_wait 250ms\n" ++ listen, .stop = 40_000, .wait = 250 },
        .{ .text = listen ++ "drain_timeout 4294967295ms\n", .stop = defaultStopTimeout(std.math.maxInt(u32)), .wait = 1_000 },
    }) |want| {
        var cfg = try parse(t.allocator, want.text);
        defer cfg.deinit();
        try t.expectEqual(want.stop, cfg.stop_timeout_ms);
        try t.expectEqual(want.wait, cfg.start_wait_ms);
    }
}

test "prefer without a poll is refused" {
    const text = "napi_prefer_busy_poll on\nlisten tcp :1 { server 127.0.0.1:2 }";
    var cfg = parse(std.testing.allocator, text) catch |e| {
        try std.testing.expectEqual(error.BadValue, e);
        return;
    };
    cfg.deinit();
    return error.TestUnexpectedResult;
}

// The specification (2026-04-27) requires the PROXY header in front of the
// payload in every datagram. zl4 used to send it once, as a datagram of its
// own, and a receiver that follows the specification then drops everything:
// dnsdist answered none of the queries relayed that way. Until zl4 sends the
// specified form, the setting is refused instead of accepted and wrong.
test "proxy_protocol on a UDP listener is refused, in either version, and `off` is not" {
    for ([_][]const u8{ "v2", "v1", "on" }) |version| {
        var text: [128]u8 = undefined;
        const config = try std.mem.print(&text, "listen udp :1 {{\n proxy_protocol {s}\n server 127.0.0.1:2\n}}", .{version});
        if (parse(std.testing.allocator, config)) |parsed| {
            var cfg = parsed;
            cfg.deinit();
            return error.TestUnexpectedResult;
        } else |e| try std.testing.expectEqual(error.BadValue, e);
    }
    var off = try parse(std.testing.allocator, "listen udp :1 {\n proxy_protocol off\n server 127.0.0.1:2\n}");
    defer off.deinit();
    try std.testing.expectEqual(ProxyProtocol.none, off.listeners[0].proxy_protocol);
    // A TCP listener beside a UDP one keeps its header.
    var both = try parse(std.testing.allocator, "listen tcp :1 {\n proxy_protocol v2\n server 127.0.0.1:2\n}\nlisten udp :1 {\n server 127.0.0.1:2\n}");
    defer both.deinit();
    try std.testing.expectEqual(ProxyProtocol.v2, both.listeners[0].proxy_protocol);
}

test "static tracking without a poll is refused" {
    const text = "napi_tracking static\nlisten tcp :1 { server 127.0.0.1:2 }";
    var cfg = parse(std.testing.allocator, text) catch |e| {
        try std.testing.expectEqual(error.BadValue, e);
        return;
    };
    cfg.deinit();
    return error.TestUnexpectedResult;
}

// What an earlier build knew is as unknown as any other word: a file that still
// asks for it is refused, never served without what it asks for.
test "an unknown directive is refused, in a listen block or outside one, and so is an unterminated block" {
    const listen = "listen udp :53 { server 10.0.0.1:1 }";
    for ([_][]const u8{
        "colour red\n" ++ listen,
        "listen udp :53 { colour red server 10.0.0.1:1 }",
        "cell a { max_flows 8 }\n" ++ listen,
        "listen udp :53 { cell a server 10.0.0.1:1 }",
        "listen udp :53 { max_buffers 8 server 10.0.0.1:1 }",
        "listen udp :53 { server 10.0.0.1:1",
    }) |text| {
        if (parse(std.testing.allocator, text)) |parsed| {
            var bad = parsed;
            bad.deinit();
            std.debug.print("parsed:\n{s}\n", .{text});
            return error.TestUnexpectedResult;
        } else |e| try std.testing.expectEqual(error.BadSyntax, e);
    }
}
