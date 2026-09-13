//! Offline declaration checks only. No source authentication or live probing.
const std = @import("std");

fn nonblank(text: []const u8) bool {
    return std.mem.trim(u8, text, " \t\r\n").len != 0;
}
fn hex(text: []const u8, exact_len: ?usize) bool {
    if (text.len == 0 or text.len % 2 != 0) return false;
    if (exact_len) |n| if (text.len != n) return false;
    for (text) |c| if (!std.ascii.isHex(c)) return false;
    return true;
}

pub const SiteRole = enum { account, commit, unaccount, retirement };
pub const SourceMode = enum { upstream, vendor };
pub const ProvenanceKind = enum { source_package, vendor_audit, image, boot_observation };

pub const Provenance = struct {
    kind: ProvenanceKind,
    id: []const u8,
    statement: []const u8,
};

pub const Site = struct {
    role: SiteRole,
    symbol: []const u8,
    source_hash: []const u8,
    instruction_hash: []const u8,
    instruction_offset: ?u64,
};

pub const Qualification = struct {
    source_mode: SourceMode = .upstream,
    source_package: ?Provenance,
    vendor_audit: ?Provenance,
    image_build_id: ?[]const u8,
    debug_build_id: ?[]const u8,
    boot_image_id: ?[]const u8,
    config_hash: ?[]const u8,
    source_to_image_attestation: ?Provenance,
    sites: []const Site,
};

pub const Result = struct {
    declaration_consistent: bool = false,
    live_probe_established: bool = false,
    authenticity_established: bool = false,
    reasons: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 },

    pub fn deinit(self: *Result, allocator: std.mem.Allocator) void {
        self.reasons.deinit(allocator);
    }
};

fn missing(result: *Result, allocator: std.mem.Allocator, reason: []const u8) !void {
    try result.reasons.append(allocator, reason);
}

pub fn validate(allocator: std.mem.Allocator, q: Qualification) !Result {
    var result = Result{};
    errdefer result.deinit(allocator);
    if (q.source_package == null) try missing(&result, allocator, "missing source package/upstream binding");
    if (q.source_mode == .vendor and q.vendor_audit == null) try missing(&result, allocator, "missing vendor source audit");
    if (q.source_package) |p| {
        if (p.kind != .source_package or !nonblank(p.id) or !nonblank(p.statement)) try missing(&result, allocator, "invalid source package provenance");
    }
    if (q.vendor_audit) |p| {
        if (p.kind != .vendor_audit or !nonblank(p.id) or !nonblank(p.statement)) try missing(&result, allocator, "invalid vendor audit provenance");
    }
    if (q.image_build_id == null) try missing(&result, allocator, "missing image build ID");
    if (q.image_build_id) |v| if (v.len == 0) try missing(&result, allocator, "empty image build ID");
    if (q.debug_build_id == null) try missing(&result, allocator, "missing debug build ID");
    if (q.debug_build_id) |v| if (v.len == 0) try missing(&result, allocator, "empty debug build ID");
    if (q.boot_image_id == null) try missing(&result, allocator, "missing booted image observation");
    if (q.boot_image_id) |v| if (v.len == 0) try missing(&result, allocator, "empty boot image ID");
    if (q.config_hash == null) try missing(&result, allocator, "missing boot config hash");
    if (q.config_hash) |v| if (!hex(v, 64)) try missing(&result, allocator, "invalid config SHA-256");
    for ([_]?[]const u8{ q.image_build_id, q.debug_build_id, q.boot_image_id }) |id| {
        if (id) |v| if (!hex(v, null)) try missing(&result, allocator, "invalid hexadecimal build ID");
    }
    if (q.source_to_image_attestation == null) try missing(&result, allocator, "missing source-to-image attestation provenance");
    if (q.source_to_image_attestation) |p| {
        if (p.kind != .image or !nonblank(p.id) or !nonblank(p.statement)) try missing(&result, allocator, "invalid source-to-image provenance");
    }
    if (q.image_build_id != null and q.debug_build_id != null and !std.mem.eql(u8, q.image_build_id.?, q.debug_build_id.?))
        try missing(&result, allocator, "image does not match debug build");
    if (q.image_build_id != null and q.boot_image_id != null and !std.mem.eql(u8, q.image_build_id.?, q.boot_image_id.?))
        try missing(&result, allocator, "booted image does not match declared image");
    for ([_]SiteRole{ .account, .commit, .unaccount, .retirement }) |role| {
        var found = false;
        for (q.sites) |site| if (site.role == role) {
            if (found) try missing(&result, allocator, "duplicate required notification site role");
            found = true;
            if (!nonblank(site.symbol)) try missing(&result, allocator, "site has no symbol");
            if (!hex(site.source_hash, 64)) try missing(&result, allocator, "invalid site source SHA-256");
            if (!hex(site.instruction_hash, 64)) try missing(&result, allocator, "invalid instruction SHA-256");
            if (site.instruction_offset == null) try missing(&result, allocator, "site has no declared instruction offset");
        };
        if (!found) try missing(&result, allocator, "missing required notification site role");
    }
    result.declaration_consistent = result.reasons.items.len == 0;
    return result;
}

const digest = "a" ** 64;
const fixture_sites = [_]Site{
    .{ .role = .account, .symbol = "synthetic_account", .source_hash = digest, .instruction_hash = digest, .instruction_offset = 0 },
    .{ .role = .commit, .symbol = "synthetic_commit", .source_hash = digest, .instruction_hash = digest, .instruction_offset = 1 },
    .{ .role = .unaccount, .symbol = "synthetic_unaccount", .source_hash = digest, .instruction_hash = digest, .instruction_offset = 2 },
    .{ .role = .retirement, .symbol = "synthetic_retirement", .source_hash = digest, .instruction_hash = digest, .instruction_offset = 3 },
};
fn fixture() Qualification {
    return .{
        .source_package = .{ .kind = .source_package, .id = "synthetic", .statement = "not authenticated" },
        .vendor_audit = null,
        .image_build_id = "aabb",
        .debug_build_id = "aabb",
        .boot_image_id = "aabb",
        .config_hash = digest,
        .source_to_image_attestation = .{ .kind = .image, .id = "synthetic", .statement = "not authenticated" },
        .sites = &fixture_sites,
    };
}

test "consistent synthetic declaration never establishes authenticity or live coverage" {
    var result = try validate(std.testing.allocator, fixture());
    defer result.deinit(std.testing.allocator);
    try std.testing.expect(result.declaration_consistent);
    try std.testing.expect(!result.authenticity_established);
    try std.testing.expect(!result.live_probe_established);
}

test "independent missing bindings and mismatches reject otherwise consistent declaration" {
    inline for (.{ "source_package", "image_build_id", "debug_build_id", "boot_image_id", "config_hash", "source_to_image_attestation" }) |field| {
        var q = fixture();
        @field(q, field) = null;
        try expectUnqualified(q);
    }
    inline for (.{ "debug_build_id", "boot_image_id" }) |field| {
        var q = fixture();
        @field(q, field) = "ccdd";
        try expectUnqualified(q);
    }
    inline for (.{ "image_build_id", "debug_build_id", "boot_image_id", "config_hash" }) |field| {
        var q = fixture();
        @field(q, field) = " ";
        try expectUnqualified(q);
    }
}

test "vendor audit and provenance content are independently checked" {
    var q = fixture();
    q.source_mode = .vendor;
    try expectUnqualified(q);
    q.vendor_audit = .{ .kind = .vendor_audit, .id = "synthetic", .statement = "synthetic audit" };
    var result = try validate(std.testing.allocator, q);
    defer result.deinit(std.testing.allocator);
    try std.testing.expect(result.declaration_consistent);
    inline for (.{ "source_package", "source_to_image_attestation", "vendor_audit" }) |field| {
        var bad = q;
        @field(bad, field).?.kind = .boot_observation;
        try expectUnqualified(bad);
        inline for (.{ "id", "statement" }) |part| {
            bad = q;
            @field(@field(bad, field).?, part) = " \t\n";
            try expectUnqualified(bad);
        }
    }
}

test "each site role field and uniqueness is independently checked" {
    for (0..fixture_sites.len) |i| {
        var sites = fixture_sites;
        var q = fixture();
        q.sites = &sites;
        sites[i].role = sites[(i + 1) % sites.len].role;
        try expectUnqualified(q);
        sites = fixture_sites;
        sites[i].instruction_offset = null;
        try expectUnqualified(q);
        inline for (.{ "symbol", "source_hash", "instruction_hash" }) |field| {
            sites = fixture_sites;
            @field(sites[i], field) = " ";
            try expectUnqualified(q);
        }
    }
}

fn expectUnqualified(q: Qualification) !void {
    var result = try validate(std.testing.allocator, q);
    defer result.deinit(std.testing.allocator);
    try std.testing.expect(!result.declaration_consistent);
}

test "rejects missing source and boot binding" {
    try expectUnqualified(.{ .source_package = null, .vendor_audit = null, .image_build_id = null, .debug_build_id = null, .boot_image_id = null, .config_hash = null, .source_to_image_attestation = null, .sites = &.{} });
}

test "rejects missing vendor audit and synthetic coverage" {
    try expectUnqualified(.{ .source_package = .{ .kind = .source_package, .id = "pkg", .statement = "declared" }, .vendor_audit = null, .image_build_id = "img", .debug_build_id = "dbg", .boot_image_id = "img", .config_hash = "cfg", .source_to_image_attestation = .{ .kind = .image, .id = "att", .statement = "declared" }, .sites = &.{} });
}
