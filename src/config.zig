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
    /// Address probed by the health checker (defaults to `addr`).
    check_addr: Addr = .{},
    /// The `server` line named `check=`: the operator's statement that a TCP
    /// connect to `check_addr` stands for this server's health. A UDP
    /// listener cannot assume it (#156), so it has to be told apart from the
    /// default, even when the two addresses are equal.
    check_set: bool = false,
    /// Index into the flat global server table.
    gid: u16 = 0,
};

pub const Health = struct {
    enabled: bool = false,
    interval_ms: u32 = 3000,
    timeout_ms: u32 = 1000,
    rise: u8 = 2,
    fall: u8 = 3,
    /// `health_send`, UDP listeners only: the datagram the checker sends to
    /// each server's own address. The server is up when a datagram comes
    /// back. Empty means none was configured.
    send: []const u8 = &.{},
};

/// The longest `health_send` payload: what fits one packet at the IPv6
/// minimum MTU (1280 less the IPv6 and UDP headers), so one limit serves both
/// families and a probe is never fragmented.
pub const MAX_HEALTH_SEND = 1232;

/// `5a4c0100...`: an even number of hex digits, 1 to `MAX_HEALTH_SEND` bytes.
fn parseHex(alloc: std.mem.Allocator, txt: []const u8) ParseError![]const u8 {
    if (txt.len == 0 or txt.len % 2 != 0 or txt.len / 2 > MAX_HEALTH_SEND) return error.BadValue;
    const out = try alloc.alloc(u8, txt.len / 2);
    for (out, 0..) |*b, i| {
        const hi = std.fmt.charToDigit(txt[2 * i], 16) catch return error.BadValue;
        const lo = std.fmt.charToDigit(txt[2 * i + 1], 16) catch return error.BadValue;
        b.* = hi << 4 | lo;
    }
    return out;
}

pub const Listener = struct {
    id: u16 = 0,
    proto: Proto = .tcp,
    addr: Addr = .{},
    servers: []Server = &.{},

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
    sndbuf: u32 = 0,
    /// TCP_NOTSENT_LOWAT: cap unsent bytes queued in the socket, so a bulk
    /// stream cannot build a deep buffer ahead of interactive traffic.
    notsent_lowat: u32 = 0,
    transparent: bool = false,

    health: Health = .{},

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
    stats: ?Addr = null,
    listeners: []Listener = &.{},
    /// Flat view of every server across every listener (health checker input).
    servers: []Server = &.{},

    pub fn deinit(self: *Config) void {
        self.arena.deinit();
    }
};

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

/// `4096`, `64k`, `2M`, `1g`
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
    return n * mul;
}

/// `500ms`, `30s`, `5m`, `1h`, bare number = seconds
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
    return n * mul;
}

fn parseU32(txt: []const u8) ParseError!u32 {
    return std.math.cast(u32, try parseSize(txt)) orelse error.BadValue;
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
const MAX_SERVERS = 4096;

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

    var lx = Lexer{ .text = text };

    while (lx.next()) |tok| {
        if (std.mem.eql(u8, tok, "listen")) {
            if (nlisteners == MAX_LISTENERS) return error.TooMany;
            const proto_txt = lx.next() orelse return error.BadSyntax;
            const addr_txt = lx.next() orelse return error.BadSyntax;
            const open = lx.next() orelse return error.BadSyntax;
            if (!std.mem.eql(u8, open, "{")) return error.BadSyntax;

            var l = Listener{ .id = @intCast(nlisteners) };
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
            try parseListenerBlock(alloc, &lx, &l, servers, &nservers, &gid);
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
            cfg.sq_entries = std.math.cast(u16, try parseSize(val)) orelse return error.BadValue;
        } else if (std.mem.eql(u8, tok, "tick")) {
            cfg.tick_ms = @intCast(try parseDuration(val));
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
            cfg.drain_timeout_ms = @intCast(try parseDuration(val));
        } else if (std.mem.eql(u8, tok, "stats")) {
            cfg.stats = Addr.parse(val) catch return error.BadAddress;
        } else if (std.mem.eql(u8, tok, "log")) {
            sys.level = if (std.mem.eql(u8, val, "debug"))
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

    cfg.listeners = listeners[0..nlisteners];
    cfg.servers = servers[0..nservers];
    try validate(&cfg);
    return cfg;
}

fn parseListenerBlock(
    alloc: std.mem.Allocator,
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
                        s.weight = std.math.cast(u16, try parseSize(value)) orelse
                            return error.BadValue;
                        if (s.weight == 0) s.weight = 1;
                    } else if (std.mem.eql(u8, key, "check")) {
                        s.check_addr = Addr.parse(value) catch return error.BadAddress;
                        s.check_set = true;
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
            l.defer_accept = @intCast(try parseDuration(val) / 1000);
        } else if (std.mem.eql(u8, tok, "fastopen")) {
            l.fastopen = try parseU32(val);
        } else if (std.mem.eql(u8, tok, "half_close")) {
            l.half_close = try parseBool(val);
        } else if (std.mem.eql(u8, tok, "connect_timeout")) {
            l.connect_timeout_ms = @intCast(try parseDuration(val));
        } else if (std.mem.eql(u8, tok, "retries")) {
            l.retries = std.math.cast(u8, try parseSize(val)) orelse return error.BadValue;
        } else if (std.mem.eql(u8, tok, "idle_timeout")) {
            l.idle_timeout_ms = @intCast(try parseDuration(val));
        } else if (std.mem.eql(u8, tok, "recv_high")) {
            l.recv_high = try parseU32(val);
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
            l.health.interval_ms = @intCast(try parseDuration(val));
            l.health.enabled = true;
        } else if (std.mem.eql(u8, tok, "health_timeout")) {
            l.health.timeout_ms = @intCast(try parseDuration(val));
        } else if (std.mem.eql(u8, tok, "health_rise")) {
            l.health.rise = std.math.cast(u8, try parseSize(val)) orelse return error.BadValue;
        } else if (std.mem.eql(u8, tok, "health_fall")) {
            l.health.fall = std.math.cast(u8, try parseSize(val)) orelse return error.BadValue;
        } else if (std.mem.eql(u8, tok, "health_send")) {
            l.health.send = parseHex(alloc, val) catch |e| {
                if (e == error.BadValue)
                    sys.err("health_send near line {d}: the datagram is written as hex digits, two per byte, 1 to {d} bytes", .{ lx.line, MAX_HEALTH_SEND });
                return e;
            };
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
        try validateHealth(l);
        if (l.recv_high < cfg.buffer_size * 2) l.recv_high = cfg.buffer_size * 2;
        if (l.retries > l.servers.len) l.retries = @intCast(l.servers.len);
    }
    return;
}

/// What a listener's health check may be (#156, ADR-0029). A TCP listener's
/// check is a TCP connect, as before. A UDP listener has no check zl4 can
/// assume: a TCP connect says nothing about a UDP service, and a datagram
/// that draws no ICMP error says nothing either, because a silent port, a
/// missing host and a rate-limited error all look the same. So `health on`
/// on a UDP listener has to name its evidence, and each form is refused
/// where it would do nothing or mean two things.
fn validateHealth(l: *const Listener) ParseError!void {
    var buf: [64]u8 = undefined;
    const at = l.addr.str(&buf);
    const probes = l.health.send.len > 0;
    if (l.proto == .tcp) {
        if (probes) {
            sys.err("health_send is for a UDP listener (listen tcp {s}): a TCP listener's check is a TCP connect. Remove health_send from this block", .{at});
            return error.BadValue;
        }
        return;
    }
    if (!l.health.enabled) {
        if (probes) {
            sys.err("health_send needs health on (listen udp {s}): without it nothing would be sent", .{at});
            return error.BadValue;
        }
        return;
    }
    var named: usize = 0;
    for (l.servers) |s| named += @intFromBool(s.check_set);
    if (probes) {
        if (named != 0) {
            sys.err("health_send and check= together (listen udp {s}): a server is checked one way. Keep health_send to probe every server with a datagram it answers, or remove it and name check=host:port on every server", .{at});
            return error.BadValue;
        }
        return;
    }
    if (named != l.servers.len) {
        sys.err("health on cannot check a UDP backend by itself (listen udp {s}): a TCP connect says nothing about a UDP service. Set health_send <hex> to probe each server with a datagram it answers, or name check=host:port on every server for a TCP port that tracks it ({d} of {d} servers have one)", .{ at, named, l.servers.len });
        return error.BadValue;
    }
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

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

test "scalar parsers" {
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

fn expectRefused(text: []const u8) !void {
    if (parse(std.testing.allocator, text)) |parsed| {
        var cfg = parsed;
        cfg.deinit();
        return error.TestUnexpectedResult;
    } else |e| try std.testing.expectEqual(error.BadValue, e);
}

// #156: the active check was a TCP connect whatever the listener's protocol,
// so `health on` marked a healthy backend that speaks only UDP as DOWN. A UDP
// listener now has to say what its check is, and is refused when it does not.
test "health on a UDP listener must name its evidence" {
    // Nothing named: this is the configuration that ejected healthy backends.
    try expectRefused("listen udp :1 {\n health on\n server 127.0.0.1:2\n}");
    // `health_interval` turns health on, so it is refused the same way.
    try expectRefused("listen udp :1 {\n health_interval 2s\n server 127.0.0.1:2\n}");
    // `check=` on some servers only leaves the others with no check.
    try expectRefused("listen udp :1 {\n health on\n server 127.0.0.1:2 check=127.0.0.1:3\n server 127.0.0.1:4\n}");

    // A TCP port named on every server, even the server's own address.
    var named = try parse(std.testing.allocator, "listen udp :1 {\n health on\n server 127.0.0.1:2 check=127.0.0.1:2\n server 127.0.0.1:4 check=127.0.0.1:5\n}");
    defer named.deinit();
    try std.testing.expect(named.listeners[0].servers[0].check_set);
    try std.testing.expectEqual(@as(usize, 0), named.listeners[0].health.send.len);

    // A datagram to send: every server is probed at its own address.
    var probed = try parse(std.testing.allocator, "listen udp :1 {\n health on\n health_send 00fF10\n server 127.0.0.1:2\n}");
    defer probed.deinit();
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0xff, 0x10 }, probed.listeners[0].health.send);
    try std.testing.expect(!probed.listeners[0].servers[0].check_set);

    // Without health nothing changes: no check, no refusal, `check=` or not.
    var off = try parse(std.testing.allocator, "listen udp :1 {\n server 127.0.0.1:2\n server 127.0.0.1:4 check=127.0.0.1:5\n}");
    defer off.deinit();
    try std.testing.expect(!off.listeners[0].health.enabled);

    // A TCP listener's check is unchanged: a connect to the server, or to `check=`.
    var tcp = try parse(std.testing.allocator, "listen tcp :1 {\n health on\n server 127.0.0.1:2\n server 127.0.0.1:4 check=127.0.0.1:5\n}");
    defer tcp.deinit();
    try std.testing.expect(tcp.listeners[0].health.enabled);
}

test "health_send is refused where it would do nothing or mean two things" {
    // Two checks for one server.
    try expectRefused("listen udp :1 {\n health on\n health_send 00\n server 127.0.0.1:2 check=127.0.0.1:3\n}");
    // A TCP listener's check is a connect.
    try expectRefused("listen tcp :1 {\n health on\n health_send 00\n server 127.0.0.1:2\n}");
    // Health off: nothing would be sent.
    try expectRefused("listen udp :1 {\n health_send 00\n server 127.0.0.1:2\n}");
    try expectRefused("listen udp :1 {\n health_send 00\n health off\n server 127.0.0.1:2\n}");
    // Not a datagram: half a byte, not hex, and longer than one packet holds.
    try expectRefused("listen udp :1 {\n health on\n health_send 0\n server 127.0.0.1:2\n}");
    try expectRefused("listen udp :1 {\n health on\n health_send zz\n server 127.0.0.1:2\n}");
    var long: [2 * (MAX_HEALTH_SEND + 1) + 80]u8 = undefined;
    const head = "listen udp :1 {\n health on\n health_send ";
    @memcpy(long[0..head.len], head);
    @memset(long[head.len..][0 .. 2 * (MAX_HEALTH_SEND + 1)], 'a');
    const tail = "\n server 127.0.0.1:2\n}";
    @memcpy(long[head.len + 2 * (MAX_HEALTH_SEND + 1) ..][0..tail.len], tail);
    try expectRefused(long[0 .. head.len + 2 * (MAX_HEALTH_SEND + 1) + tail.len]);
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
