const std = @import("std");
const m = @import("validation_manifest.zig");
const f = m.fixtures;
const b7 = @import("validation_b7.zig");

const t = std.testing;

fn json(a: std.mem.Allocator, value: anytype) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    try m.writeJson(value, &w.writer);
    return w.written();
}

// ---------------------------------------------------------------------------
// the kernel tool's own document shapes
//
// Field names follow `bench/kernel/README.md`'s reviewed profile v1,
// `resolve.resolve`'s candidate, `collect.capture`'s ownership record and
// runtime mapping, and `attempt.finalize`'s material. The archive-local file
// names are the tool's own constants.
// ---------------------------------------------------------------------------

const nonce = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const other_sha = "0000000000000000000000000000000000000000000000000000000000000000";
const instruction_sha = "1111111111111111111111111111111111111111111111111111111111111111";
const image_sha = "2222222222222222222222222222222222222222222222222222222222222222";
const debug_sha = "3333333333333333333333333333333333333333333333333333333333333333";
/// The GNU build ID of the fixture image: 20 bytes, as `ld` emits.
const build_id = "0102030405060708090a0b0c0d0e0f1011121314";
const other_build_id = "ffffffffffffffffffffffffffffffffffffffff";
const group = "zl4_0123456789abcdef0123456789abcdef";

const HashedFile = struct { path: []const u8, sha256: []const u8 };
const SourceFile = struct { file: []const u8, sha256: []const u8 };

const Site = struct {
    role: []const u8,
    source_file: []const u8,
    location: []const u8,
    rationale: []const u8 = "reviewed against the tag's source and the complete disassembly",
    operands: std.json.ArrayHashMap([]const u8),
};

const Review = struct {
    kind: []const u8 = "human-reviewed-kernel",
    reviewer: []const u8 = "kernel reviewer",
    reference: []const u8 = "review ticket 77-B7",
    instruction_sha256: []const u8 = instruction_sha,
    definition_sha256: std.json.ArrayHashMap([]const u8),
};

const CoverageReview = struct {
    parent_notification_binding: []const u8 = "text",
    sendmsg_imported_length_not_sqe_len: []const u8 = "text",
    account_refusal_and_committed_accumulation: []const u8 = "text",
    every_linked_unaccount: []const u8 = "text",
    every_linked_retirement: []const u8 = "text",
};

const Profile = struct {
    version: u32 = 1,
    build_id: []const u8 = build_id,
    source_mode: []const u8 = "upstream",
    source_identity: []const u8 = "v6.17",
    source_binding: HashedFile,
    accounting_audit: HashedFile,
    config: HashedFile,
    vendor_audit: ?HashedFile = null,
    sources: []const SourceFile = &.{
        .{ .file = "io_uring/net.c", .sha256 = other_sha },
        .{ .file = "io_uring/notif.h", .sha256 = other_sha },
        .{ .file = "io_uring/notif.c", .sha256 = other_sha },
    },
    opcode_coverage: []const []const u8 = &.{ "SEND_ZC", "SENDMSG_ZC" },
    coverage_review: CoverageReview = .{},
    sites: std.json.ArrayHashMap(Site),
    review: Review,
    /// A reviewer's annotation the verifier must read past.
    notes: []const u8 = "annotated",
};

const Resolved = struct {
    version: u32 = 1,
    profile_sha256: []const u8,
    image: []const u8 = "/boot/vmlinux",
    debug: []const u8 = "/usr/lib/debug/vmlinux",
    source: []const u8 = "/src/linux",
    build_id: []const u8 = build_id,
    image_sha256: []const u8 = image_sha,
    debug_sha256: []const u8 = debug_sha,
    disassembly_sha256: []const u8 = instruction_sha,
    definitions: std.json.ArrayHashMap([]const []const u8),
};

const Ownership = struct {
    group: []const u8 = group,
    events: []const [2][]const u8,
};

const Mapping = struct {
    original_site: []const u8,
    original_definition: []const u8,
    installed_definition: []const u8,
    named_recipe: []const u8,
    kind: []const u8,
    original_definition_sha256: []const u8 = other_sha,
    installed_definition_sha256: []const u8 = other_sha,
};

const Material = struct {
    version: u32 = 1,
    attempt_nonce: []const u8 = nonce,
    attempt_id: ?[]const u8 = null,
    errors: []const []const u8 = &.{},
    attempt_complete: bool = false,
    authoritative: bool = false,
    live_qualified: bool = false,
    status: []const u8 = "incomplete",
    child_reconciled: bool = true,
    profile_sha256: ?[]const u8 = null,
    /// Diagnostics the verifier must read past.
    perf_pid: u32 = 17,
    probe_cleanup_ns: u64 = 229752187000000,
    runtime_build_id: []const u8 = build_id,
    causes: []const struct { kind: []const u8, stage: []const u8, detail: []const u8 } = &.{},
    artifacts: std.json.ArrayHashMap([]const u8),
};

/// One reviewed site and the definitions the resolver generated for it. The
/// account-entry site has two inline instances, as an inlined helper does.
const Recipe = struct {
    name: []const u8,
    role: []const u8,
    file: []const u8,
    location: []const u8,
    operands: []const []const u8,
    bodies: []const []const u8,
};

const v617_recipes = [_]Recipe{
    .{ .name = "zc_bind", .role = "binding", .file = b7.net_file, .location = "io_send_zc_prep:12", .operands = &.{ "parent=%di:u64", "opcode=+24(%di):u8", "user_data=+40(%di):u64", "notif=%ax:u64" }, .bodies = &.{"io_send_zc_prep+0x4a"} },
    .{ .name = "zc_len", .role = "imported_length", .file = b7.net_file, .location = "io_send_zc_prep:20", .operands = &.{ "parent=%di:u64", "notif=%ax:u64", "imported_length=+16(%bx):u64" }, .bodies = &.{"io_send_zc_prep+0x9c"} },
    .{ .name = "acct_entry", .role = "account_entry", .file = b7.notif_header, .location = "io_notif_account_mem:3", .operands = &.{ "notif=%di:u64", "requested_pages=%si:u64", "accumulated_pages=+8(%di):u64" }, .bodies = &.{ "io_send_zc_prep+0xc0", "io_send_zc_prep+0x1f2" } },
    .{ .name = "acct_out", .role = "account_outcome", .file = b7.notif_header, .location = "io_notif_account_mem:8", .operands = &.{ "notif=%di:u64", "result=%ax:s32", "accumulated_pages=+8(%di):u64" }, .bodies = &.{"io_send_zc_prep+0xd8"} },
    .{ .name = "acct_commit", .role = "commit", .file = b7.notif_header, .location = "io_notif_account_mem:9", .operands = &.{ "notif=%di:u64", "accumulated_pages=+8(%di):u64" }, .bodies = &.{"io_send_zc_prep+0xe4"} },
    .{ .name = "unacct", .role = "unaccount_loop", .file = b7.notif_file, .location = "io_notif_tw_complete:5", .operands = &.{ "notif=%di:u64", "next=+32(%di):u64", "accumulated_pages=+8(%di):u64" }, .bodies = &.{"io_notif_tw_complete+0x20"} },
    .{ .name = "retire", .role = "retirement_loop", .file = b7.notif_file, .location = "io_notif_tw_complete:12", .operands = &.{ "notif=%di:u64", "next=+32(%di):u64" }, .bodies = &.{"io_notif_tw_complete+0x5e"} },
};

const v612_recipes = [_]Recipe{
    .{ .name = "zc_bind", .role = "binding", .file = b7.net_file, .location = "io_send_zc_import:4", .operands = &.{ "parent=%di:u64", "opcode=+24(%di):u8", "user_data=+40(%di):u64", "notif=%ax:u64" }, .bodies = &.{"io_send_zc_import+0x10"} },
    .{ .name = "zc_len", .role = "imported_length", .file = b7.net_file, .location = "io_send_zc_import:9", .operands = &.{ "parent=%di:u64", "notif=%ax:u64", "imported_length=+16(%bx):u64" }, .bodies = &.{"io_send_zc_import+0x3c"} },
    .{ .name = "acct_entry", .role = "account_entry", .file = b7.net_file, .location = "io_send_zc_import:11", .operands = &.{ "notif=%di:u64", "requested_pages=%si:u64", "accumulated_pages=+8(%di):u64" }, .bodies = &.{"io_send_zc_import+0x50"} },
    .{ .name = "acct_out", .role = "account_outcome", .file = b7.notif_header, .location = "io_notif_account_mem:8", .operands = &.{ "notif=%di:u64", "result=%ax:s32", "accumulated_pages=+8(%di):u64" }, .bodies = &.{"io_send_zc_import+0x6a"} },
    .{ .name = "acct_commit", .role = "commit", .file = b7.notif_header, .location = "io_notif_account_mem:9", .operands = &.{ "notif=%di:u64", "accumulated_pages=+8(%di):u64" }, .bodies = &.{"io_send_zc_import+0x74"} },
    .{ .name = "unacct", .role = "unaccount_loop", .file = b7.notif_file, .location = "io_notif_tw_complete:5", .operands = &.{ "notif=%di:u64", "next=+32(%di):u64", "accumulated_pages=+8(%di):u64" }, .bodies = &.{"io_notif_tw_complete+0x20"} },
    .{ .name = "retire", .role = "retirement_loop", .file = b7.notif_file, .location = "io_notif_tw_complete:12", .operands = &.{ "notif=%di:u64", "next=+32(%di):u64" }, .bodies = &.{"io_notif_tw_complete+0x5e"} },
    .{ .name = "msg_nocharge", .role = "no_charge", .file = b7.net_file, .location = "io_sendmsg_zc:30", .operands = &.{ "parent=%di:u64", "notif=%ax:u64" }, .bodies = &.{"io_sendmsg_zc+0x88"} },
};

// ---------------------------------------------------------------------------
// scenario
// ---------------------------------------------------------------------------

const prefix = "raw/kernel-attempt__";
const descriptor_path = "raw/b7-kernel-identity.json";
const release_path = "raw/kernel-osrelease";

/// Synthetic identity-chain mutation fixture. It exercises individual rules;
/// the separately producer-validated shared control establishes compatibility.
/// Resealing follows the producer's dependency order, not a live acquisition.
const Scenario = struct {
    arena: std.mem.Allocator,
    manifest: m.Manifest,
    run: m.Run,
    arming: m.Arming,
    recipes: []const Recipe,
    profile: Profile,
    material: Material,
    /// Raw bytes of the non-JSON sources.
    release: []const u8 = "6.17.0-zl4\n",
    notes: []const u8,
    boot: []const u8,
    config: []const u8 = "CONFIG_IO_URING=y\nCONFIG_IKCONFIG_PROC=y\n",
    source_binding: []const u8 = "source binding: tag v6.17, commit ..., image build id ...\n",
    accounting_audit: []const u8 = "accounting audit: io_send_zc_prep charges both opcodes once in prep\n",
    vendor_audit: ?[]const u8 = null,
    /// Overrides for the bytes of one JSON source.
    raw_profile: ?[]const u8 = null,
    raw_resolved: ?[]const u8 = null,
    raw_ownership: ?[]const u8 = null,
    raw_mapping: ?[]const u8 = null,
    raw_material: ?[]const u8 = null,
    raw_descriptor: ?[]const u8 = null,
    /// Hooks a mutation can set to alter one generated document.
    drop_format: ?[]const u8 = null,
    installed_body_suffix: []const u8 = "",
    duplicate_event: bool = false,
    skip_last_event: bool = false,
    mapping_key_slash: bool = false,
    wrong_event_index: bool = false,
    original_prefix: []const u8 = "p:",
    installed_prefix: ?[]const u8 = null,
    no_operands: bool = false,
    tab_in_body: bool = false,
    group_override: ?[]const u8 = null,
    drop_resolved_site: ?[]const u8 = null,
    ghost_site: bool = false,
    empty_resolved_site: ?[]const u8 = null,
    mapping_installed_suffix: []const u8 = "",
    mapping_sha: ?[]const u8 = null,
    mapping_kind_blank: bool = false,
    /// The producer every source and the descriptor name.
    producer: []const u8 = "collector",
    /// An extra entry for the material's digest map.
    material_extra: ?[2][]const u8 = null,
    /// One archive file whose material digest is wrong.
    material_wrong_digest: ?[]const u8 = null,
    /// The subject every copied source names, and the material's stated domain.
    source_subject: []const u8 = "collector",
    material_domain: m.ClockDomain = .monotonic,
    /// Definition and event mutations that keep every count equal.
    bad_operand: bool = false,
    installed_name_mismatch: bool = false,
    duplicate_replacing_last: bool = false,
    original_site_wrong: bool = false,
    /// Leave the profile's `vendor_audit` unset even when the file is offered.
    profile_omits_vendor: bool = false,
    /// The registry the fixture is anchored in. Rebuilt by `seal`.
    registry: [1]b7.ReviewedKernel = undefined,
    anchor_tag: []const u8 = "v6.17",
    bundle: b7.Bundle = undefined,
    artifacts: std.ArrayList(m.ArtifactInput) = .empty,
    descriptor_index: usize = 0,

    fn init(arena: std.mem.Allocator, slugs: []u8, cell: []const u8, recipes: []const Recipe) !Scenario {
        var spec = f.spec(.zc4, 0);
        spec.kernel_cell = cell;
        spec.shape.workload = .{ .bulk = .{ .size_bytes = 65536, .connections = 1, .direction = .bidirectional, .bytes_per_connection = 1048576 } };
        spec.required_evidence = try arena.dupe(m.EvidenceRequirement, &.{
            .{ .key = .b7_kernel_source_identity, .subject_actor_id = "kernel", .producer_actor_id = "collector" },
        });
        const rows = try m.declareRows(arena, &.{spec}, slugs);
        var manifest = f.manifest(rows[0]);
        manifest.assigned_identities = &.{};
        const bins = try arena.dupe(m.ObservedBinary, &f.binaries(4));
        var arming = f.arming(manifest, bins);
        const actors = try arena.dupe(m.Actor, &.{ f.actors[0], f.actors[1] });
        actors[1].actor_id = "collector";
        actors[1].role = "collector";
        actors[1].pid = 300;
        actors[1].tids = &.{300};
        actors[1].affinity_effective = "3";
        actors[1].identity = null;
        actors[1].executable = null;
        arming.actors = actors;
        var self: Scenario = .{
            .arena = arena,
            .manifest = manifest,
            .run = f.run(rows),
            .arming = arming,
            .recipes = recipes,
            .profile = undefined,
            .material = .{ .artifacts = .{} },
            .notes = try notesFor(arena, build_id, true),
            .boot = try std.fmt.allocPrint(arena, "{s}\n", .{f.boot_id}),
        };
        self.profile = try self.buildProfile();
        try self.seal();
        return self;
    }

    /// `/sys/kernel/notes` for an image with the given build ID: a Linux
    /// version note first, so the walk has to skip one, then the GNU note.
    fn notesFor(arena: std.mem.Allocator, id_hex: []const u8, with_other: bool) ![]const u8 {
        var out: std.ArrayList(u8) = .empty;
        if (with_other) try note(arena, &out, "Linux\x00", 0x100, "\x00\x11\x06\x00");
        var desc: [64]u8 = undefined;
        const n = try std.fmt.hexToBytes(&desc, id_hex);
        try note(arena, &out, "GNU\x00", 3, n);
        return out.items;
    }

    fn note(arena: std.mem.Allocator, out: *std.ArrayList(u8), name: []const u8, kind: u32, desc: []const u8) !void {
        var header: [12]u8 = undefined;
        std.mem.writeInt(u32, header[0..4], @intCast(name.len), .little);
        std.mem.writeInt(u32, header[4..8], @intCast(desc.len), .little);
        std.mem.writeInt(u32, header[8..12], kind, .little);
        try out.appendSlice(arena, &header);
        try out.appendSlice(arena, name);
        try out.appendNTimes(arena, 0, (4 - name.len % 4) % 4);
        try out.appendSlice(arena, desc);
        try out.appendNTimes(arena, 0, (4 - desc.len % 4) % 4);
    }

    fn buildProfile(self: *Scenario) !Profile {
        var sites: std.json.ArrayHashMap(Site) = .{};
        var digests: std.json.ArrayHashMap([]const u8) = .{};
        for (self.recipes) |recipe| {
            var operands: std.json.ArrayHashMap([]const u8) = .{};
            for (recipe.operands) |operand| {
                const eq = std.mem.indexOfScalar(u8, operand, '=').?;
                try operands.map.put(self.arena, operand[0..eq], operand[eq + 1 ..]);
            }
            try sites.map.put(self.arena, recipe.name, .{ .role = recipe.role, .source_file = recipe.file, .location = recipe.location, .operands = operands });
            var definitions: std.ArrayList([]const u8) = .empty;
            for (recipe.bodies, 0..) |body, index| try definitions.append(self.arena, try self.definition(recipe, body, index));
            var encoded: std.Io.Writer.Allocating = .init(self.arena);
            try std.json.Stringify.value(definitions.items, .{ .whitespace = .indent_2, .escape_unicode = true }, &encoded.writer);
            try encoded.writer.writeByte('\n');
            const digest = m.sha256Hex(encoded.written());
            try digests.map.put(self.arena, recipe.name, try self.arena.dupe(u8, digest.slice()));
        }
        return .{
            .source_binding = .{ .path = "/review/source-binding.txt", .sha256 = "" },
            .accounting_audit = .{ .path = "/review/accounting-audit.txt", .sha256 = "" },
            .config = .{ .path = "/boot/config", .sha256 = "" },
            .sites = sites,
            .review = .{ .definition_sha256 = digests },
        };
    }

    fn definition(self: *Scenario, recipe: Recipe, body: []const u8, index: usize) ![]const u8 {
        var text: std.ArrayList(u8) = .empty;
        try text.print(self.arena, "{s}zl4/{s}_{d} {s}{s}", .{ self.original_prefix, recipe.name, index, body, if (self.tab_in_body) "\t" else "" });
        if (!self.no_operands) for (recipe.operands) |operand| try text.print(self.arena, " {s}", .{operand});
        if (self.bad_operand) try text.appendSlice(self.arena, " bare=");
        return text.items;
    }

    /// A digest as arena-owned text: `Sha256Hex.slice` borrows the struct.
    fn hex(self: *Scenario, artifact: m.ArtifactInput) ![]const u8 {
        return self.arena.dupe(u8, artifact.ref.sha256.slice());
    }

    fn raw(self: *Scenario, name: []const u8, content: []const u8, domain: m.ClockDomain) !m.ArtifactInput {
        const path = try std.fmt.allocPrint(self.arena, "{s}{s}", .{ prefix, name });
        const subjects = try self.arena.dupe([]const u8, &.{self.source_subject});
        return f.artifactFrom(path, self.producer, subjects, content, &.{}, domain);
    }

    /// Rebuild the archive in the order the producer builds it: the profile's
    /// file digests, the resolver's candidate over the profile's digest, the
    /// owned events over the resolver's definitions, the mapping over both,
    /// and finally the material over every file.
    fn seal(self: *Scenario) !void {
        self.artifacts = .empty;
        try self.artifacts.append(self.arena, f.processArtifact(f.process_json));
        const release = f.artifactFrom(release_path, self.producer, &.{"collector"}, self.release, &.{}, .none);
        const notes = try self.raw(b7.notes_name, self.notes, .none);
        const boot = try self.raw(b7.boot_id_name, self.boot, .none);
        const config = try self.raw(b7.config_name, self.config, .none);
        const binding = try self.raw(b7.source_binding_name, self.source_binding, .none);
        const audit = try self.raw(b7.accounting_audit_name, self.accounting_audit, .none);
        const vendor: ?m.ArtifactInput = if (self.vendor_audit) |text| try self.raw(b7.vendor_audit_name, text, .none) else null;
        self.profile.config.sha256 = try self.hex(config);
        self.profile.source_binding.sha256 = try self.hex(binding);
        self.profile.accounting_audit.sha256 = try self.hex(audit);
        if (vendor) |v| if (!self.profile_omits_vendor) {
            if (self.profile.vendor_audit == null) self.profile.vendor_audit = .{ .path = "/review/vendor-audit.txt", .sha256 = "" };
            self.profile.vendor_audit.?.sha256 = try self.hex(v);
        };
        const profile_bytes = self.raw_profile orelse try json(self.arena, self.profile);
        const profile = try self.raw(b7.profile_name, profile_bytes, .none);
        const profile_sha = try self.hex(profile);

        var definitions: std.json.ArrayHashMap([]const []const u8) = .{};
        var events: std.ArrayList([2][]const u8) = .empty;
        var mapping: std.json.ArrayHashMap(Mapping) = .{};
        var formats: std.ArrayList([]const u8) = .empty;
        const owned_group = self.group_override orelse group;
        var recipes: std.ArrayList(Recipe) = .empty;
        for (self.recipes) |recipe| if (self.drop_resolved_site == null or !std.mem.eql(u8, self.drop_resolved_site.?, recipe.name)) try recipes.append(self.arena, recipe);
        // A site the resolver generated that the reviewed profile never named.
        if (self.ghost_site) try recipes.append(self.arena, .{ .name = "ghost", .role = "bypass", .file = b7.net_file, .location = "io_send_zc_prep:40", .operands = &.{"notif=%ax:u64"}, .bodies = &.{"io_send_zc_prep+0x300"} });
        for (recipes.items, 0..) |recipe, r| {
            var list: std.ArrayList([]const u8) = .empty;
            if (self.empty_resolved_site != null and std.mem.eql(u8, self.empty_resolved_site.?, recipe.name)) {
                try definitions.map.put(self.arena, recipe.name, list.items);
                continue;
            }
            for (recipe.bodies, 0..) |body, i| {
                const original = try self.definition(recipe, body, i);
                try list.append(self.arena, original);
                if (self.skip_last_event and r + 1 == recipes.items.len and i + 1 == recipe.bodies.len) continue;
                // A wrong index that is still unique, so that only the naming
                // rule and not the duplicate-name rule refuses it.
                const index = if (self.wrong_event_index and i == 0 and recipe.bodies.len > 1) i + 7 else i;
                const name = try std.fmt.allocPrint(self.arena, "{s}/{s}_{s}_{d}", .{ owned_group, owned_group, recipe.name, index });
                const body_start = std.mem.indexOfScalar(u8, original, ' ').? + 1;
                const installed_name = if (self.installed_name_mismatch and r == 0) try std.fmt.allocPrint(self.arena, "{s}/{s}_{s}_9", .{ owned_group, owned_group, recipe.name }) else name;
                const installed = try std.fmt.allocPrint(self.arena, "{s}{s} {s}{s}", .{ self.installed_prefix orelse self.original_prefix, installed_name, original[body_start..], self.installed_body_suffix });
                if (self.duplicate_replacing_last and r + 1 == recipes.items.len and i + 1 == recipe.bodies.len) {
                    try events.append(self.arena, events.items[0]);
                } else try events.append(self.arena, .{ name, installed });
                if (self.duplicate_event and r == 0) try events.append(self.arena, .{ name, installed });
                const key = try self.arena.dupe(u8, name);
                if (!self.mapping_key_slash) std.mem.replaceScalar(u8, key, '/', ':');
                const original_site = try std.fmt.allocPrint(self.arena, "zl4{c}{s}_{d}", .{ @as(u8, if (self.original_site_wrong) '/' else ':'), recipe.name, i });
                const mapped_installed = try std.fmt.allocPrint(self.arena, "{s}{s}", .{ installed, self.mapping_installed_suffix });
                const original_digest = m.sha256Hex(original);
                const installed_digest = m.sha256Hex(mapped_installed);
                try mapping.map.put(self.arena, key, .{ .original_site = original_site, .original_definition = original, .installed_definition = mapped_installed, .named_recipe = recipe.name, .kind = if (self.mapping_kind_blank) " " else recipe.role, .original_definition_sha256 = self.mapping_sha orelse try self.arena.dupe(u8, original_digest.slice()), .installed_definition_sha256 = self.mapping_sha orelse try self.arena.dupe(u8, installed_digest.slice()) });
                try formats.append(self.arena, try std.fmt.allocPrint(self.arena, "{s}_{s}_{d}.format", .{ owned_group, recipe.name, index }));
            }
            try definitions.map.put(self.arena, recipe.name, list.items);
        }
        const resolved_doc: Resolved = .{ .profile_sha256 = profile_sha, .build_id = self.profile.build_id, .definitions = definitions };
        const resolved = try self.raw(b7.resolved_name, self.raw_resolved orelse try json(self.arena, resolved_doc), .none);
        const ownership_doc: Ownership = .{ .group = owned_group, .events = events.items };
        const ownership = try self.raw(b7.ownership_name, self.raw_ownership orelse try json(self.arena, ownership_doc), .none);
        const mapping_bytes = self.raw_mapping orelse try json(self.arena, mapping);
        const mapped = try self.raw(b7.mapping_name, mapping_bytes, .none);

        // The material digests every archive file, at the collected digest.
        var artifacts: std.json.ArrayHashMap([]const u8) = .{};
        const files = [_]struct { name: []const u8, input: m.ArtifactInput }{
            .{ .name = b7.profile_name, .input = profile },
            .{ .name = b7.notes_name, .input = notes },
            .{ .name = b7.boot_id_name, .input = boot },
            .{ .name = b7.config_name, .input = config },
            .{ .name = b7.source_binding_name, .input = binding },
            .{ .name = b7.accounting_audit_name, .input = audit },
            .{ .name = b7.resolved_name, .input = resolved },
            .{ .name = b7.ownership_name, .input = ownership },
            .{ .name = b7.mapping_name, .input = mapped },
        };
        for (files) |file| try artifacts.map.put(self.arena, file.name, try self.hex(file.input));
        if (vendor) |v| try artifacts.map.put(self.arena, b7.vendor_audit_name, try self.hex(v));
        if (self.material_extra) |extra| try artifacts.map.put(self.arena, extra[0], extra[1]);
        if (self.material_wrong_digest) |name| try artifacts.map.put(self.arena, name, other_sha);
        var format_refs: std.ArrayList(m.ArtifactRef) = .empty;
        var format_inputs: std.ArrayList(m.ArtifactInput) = .empty;
        for (formats.items) |format| {
            const bytes = try std.fmt.allocPrint(self.arena, "name: {s}\nID: 42\nformat:\n", .{format});
            const source = try self.raw(format, bytes, .none);
            try format_inputs.append(self.arena, source);
            try format_refs.append(self.arena, source.ref);
            if (self.drop_format == null or !std.mem.eql(u8, self.drop_format.?, format)) try artifacts.map.put(self.arena, format, try self.hex(source));
        }
        // The rest of a real archive: commands, perf data, the ledger.
        for ([_][]const u8{ "attempt.json", "terminal.json", "child-ledger-result.json", "perf.data", "perf.script", "capture-start.json", "kprobe-profile-before", "kprobe-profile-after" }) |name| {
            if (!std.mem.eql(u8, name, "terminal.json")) try artifacts.map.put(self.arena, name, other_sha);
        }
        var i: usize = 0;
        while (i < 40) : (i += 1) try artifacts.map.put(self.arena, try std.fmt.allocPrint(self.arena, "command-{d:0>3}.stdout", .{i}), other_sha);
        var material_doc = self.material;
        material_doc.artifacts = artifacts;
        const material = try self.raw(b7.material_name, self.raw_material orelse try json(self.arena, material_doc), self.material_domain);

        for ([_]m.ArtifactInput{ release, material, profile, notes, boot, config, binding, audit, resolved, ownership, mapped }) |source| try self.artifacts.append(self.arena, source);
        if (vendor) |v| try self.artifacts.append(self.arena, v);
        try self.artifacts.appendSlice(self.arena, format_inputs.items);

        self.bundle = .{
            .schema = b7.schema,
            .schema_version = 1,
            .attempt = self.manifest.attempt,
            .kernel_release = release.ref,
            .material = material.ref,
            .profile = profile.ref,
            .runtime_notes = notes.ref,
            .boot_id = boot.ref,
            .config = config.ref,
            .source_binding = binding.ref,
            .accounting_audit = audit.ref,
            .vendor_audit = if (vendor) |v| v.ref else null,
            .resolved = resolved.ref,
            .ownership = ownership.ref,
            .runtime_mapping = mapped.ref,
            .formats = format_refs.items,
        };
        self.registry = .{.{ .profile_sha256 = profile_sha, .audited_upstream_tag = self.anchor_tag }};
        try self.reseal();
    }

    fn reseal(self: *Scenario) !void {
        const bytes = self.raw_descriptor orelse try json(self.arena, self.bundle);
        self.descriptor_index = self.artifacts.items.len;
        try self.artifacts.append(self.arena, f.artifactFrom(descriptor_path, self.producer, &.{"kernel"}, bytes, &.{.b7_kernel_source_identity}, .none));
        for (self.artifacts.items) |*artifact| artifact.boot_id = f.boot_id;
    }

    fn context(self: *Scenario) !*m.AttemptContext {
        const refs = try self.arena.alloc(m.ArtifactRef, self.artifacts.items.len);
        for (self.artifacts.items, refs) |artifact, *ref| ref.* = artifact.ref;
        const lifecycle = f.lifecycle(self.manifest.attempt, refs);
        const ctx = try self.arena.create(m.AttemptContext);
        ctx.* = .{
            .run = self.run,
            .manifest = self.manifest,
            .arming = self.arming,
            .milestones = try self.arena.dupe(m.Milestone, &lifecycle),
            .collected = refs,
            .artifacts = self.artifacts.items,
        };
        return ctx;
    }

    fn input(self: *Scenario) !m.VerifyInput {
        return .{
            .key = .b7_kernel_source_identity,
            .subject_actor_id = "kernel",
            .artifact = self.artifacts.items[self.descriptor_index],
            .assigned_identity = null,
            .context = try self.context(),
        };
    }

    /// Reseal and judge against the fixture anchor. Every mutation test goes
    /// through here so that no test judges a chain it forgot to rebuild.
    fn judge(self: *Scenario) !m.VerifyOutcome {
        try self.seal();
        return b7.verifyWith(try self.input(), &self.registry);
    }

    fn expectGap(self: *Scenario, gap: m.AdmissionGap) !void {
        const seen = try self.judge();
        try t.expectEqual(m.EvidenceState.unverifiable, seen.state);
        try m.expectAdmissionGap(gap, seen.admission_gap);
    }

    fn expectState(self: *Scenario, state: m.EvidenceState) !void {
        try t.expectEqual(state, (try self.judge()).state);
    }

    fn expectPresent(self: *Scenario, vendor: bool) !void {
        const seen = try self.judge();
        try t.expectEqual(m.EvidenceState.present, seen.state);
        try t.expectEqual(@as(?m.AdmissionGap, null), seen.admission_gap);
        try t.expectEqual(@as(u64, @intFromBool(vendor)), seen.vendor_kernel_audited);
    }

    fn classify(self: *Scenario) !m.Classified {
        try self.seal();
        return self.classifySealed();
    }

    fn classifySealed(self: *Scenario) !m.Classified {
        const ctx = try self.context();
        var journal: std.Io.Writer.Allocating = .init(self.arena);
        for (ctx.milestones) |milestone| try m.writeJson(milestone, &journal.writer);
        return m.classifyAttempt(t.allocator, .{
            .run = self.run,
            .run_bytes = try json(self.arena, self.run),
            .manifest = self.manifest,
            .manifest_bytes = try json(self.arena, self.manifest),
            .arming = self.arming,
            .arming_bytes = try json(self.arena, self.arming),
            .milestones = ctx.milestones,
            .milestones_bytes = journal.written(),
            .artifacts = self.artifacts.items,
            .classified = .{ .realtime_ns = 10000, .monotonic_ns = 10000, .boottime_ns = 10000 },
            .analyzer_source_commit = f.commit,
        });
    }

    /// The reviewed profile with one site's field replaced.
    fn site(self: *Scenario, name: []const u8) *Site {
        return self.profile.sites.map.getPtr(name).?;
    }
};

const Fixture = struct {
    arena: std.heap.ArenaAllocator,
    slugs: [64]u8 = undefined,
    fn deinit(self: *Fixture) void {
        self.arena.deinit();
    }
};

fn v617(fx: *Fixture) !Scenario {
    return Scenario.init(fx.arena.allocator(), &fx.slugs, "v6.17", &v617_recipes);
}

fn v612(fx: *Fixture) !Scenario {
    var s = try Scenario.init(fx.arena.allocator(), &fx.slugs, "v6.12", &v612_recipes);
    s.profile.source_identity = "v6.12";
    s.anchor_tag = "v6.12";
    s.release = "6.12.0-zl4\n";
    return s;
}

fn producerControl(fx: *Fixture) !Scenario {
    const a = fx.arena.allocator();
    const Container = struct {
        files: std.json.ArrayHashMap([]const u8),
        hex_files: std.json.ArrayHashMap([]const u8),
    };
    const container = try std.json.parseFromSliceLeaky(Container, a, @embedFile("kernel/fixtures/b7-v617.json"), .{ .ignore_unknown_fields = true });
    var s = try v617(fx);
    s.artifacts = .empty;
    try s.artifacts.append(a, f.processArtifact(f.process_json));
    var refs: std.StringHashMap(m.ArtifactRef) = .init(a);
    var files = container.files.map.iterator();
    while (files.next()) |entry| {
        const name = entry.key_ptr.*;
        if (std.mem.eql(u8, name, "terminal.lock") or std.mem.eql(u8, name, "kernel-osrelease")) continue;
        const source = try s.raw(name, entry.value_ptr.*, if (std.mem.eql(u8, name, b7.material_name)) .monotonic else .none);
        try s.artifacts.append(a, source);
        try refs.put(name, source.ref);
    }
    const notes_hex = container.hex_files.map.get("runtime-notes").?;
    const notes = try std.fmt.hexToBytes(try a.alloc(u8, notes_hex.len / 2), notes_hex);
    const source = try s.raw(b7.notes_name, notes, .none);
    try s.artifacts.append(a, source);
    try refs.put(b7.notes_name, source.ref);
    const release = f.artifactFrom(release_path, "collector", &.{"collector"}, container.files.map.get("kernel-osrelease").?, &.{}, .none);
    try s.artifacts.append(a, release);
    var formats: std.ArrayList(m.ArtifactRef) = .empty;
    var ref_it = refs.iterator();
    while (ref_it.next()) |entry| if (std.mem.endsWith(u8, entry.key_ptr.*, ".format")) try formats.append(a, entry.value_ptr.*);
    s.bundle = .{
        .schema = b7.schema,
        .schema_version = 1,
        .attempt = s.manifest.attempt,
        .kernel_release = release.ref,
        .material = refs.get(b7.material_name).?,
        .profile = refs.get(b7.profile_name).?,
        .runtime_notes = source.ref,
        .boot_id = refs.get(b7.boot_id_name).?,
        .config = refs.get(b7.config_name).?,
        .source_binding = refs.get(b7.source_binding_name).?,
        .accounting_audit = refs.get(b7.accounting_audit_name).?,
        .vendor_audit = null,
        .resolved = refs.get(b7.resolved_name).?,
        .ownership = refs.get(b7.ownership_name).?,
        .runtime_mapping = refs.get(b7.mapping_name).?,
        .formats = formats.items,
    };
    // Independently pinned by the Python producer control, never a production
    // qualification. Do not derive this anchor from the artifact under test.
    s.registry = .{.{ .profile_sha256 = "f0dbe9aaf19023200986bac2c189503d96c7dfb3390187c9a61afadced59a0ce", .audited_upstream_tag = "v6.17" }};
    s.arming.host.boot_id = std.mem.trimEnd(u8, container.files.map.get("boot-id").?, "\n");
    try s.reseal();
    for (s.artifacts.items) |*artifact| artifact.boot_id = s.arming.host.boot_id;
    return s;
}

test "producer-generated archive reaches conditional B7 admission and the production refusal" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    var s = try producerControl(&fx);
    try t.expectEqual(@as(usize, 14), s.bundle.formats.len);
    try t.expectEqual(m.EvidenceState.present, b7.verifyWith(try s.input(), &s.registry).state);
    const production = try s.classifySealed();
    defer production.deinit(t.allocator);
    try t.expectEqual(m.Classification.unestablished, production.result.classification);
    try t.expectEqual(@as(usize, 1), production.result.reasons.len);
    try t.expectEqual(m.ReasonCode.evidence_admission_refused, production.result.reasons[0].code);
    try t.expectEqualStrings(b7.profile_unreviewed_gap.text, production.result.reasons[0].detail.actual.?);
}

// ---------------------------------------------------------------------------
// what the verifier can and cannot reach
// ---------------------------------------------------------------------------

test "consumer window sizes remain explicit" {
    try t.expectEqual(@as(usize, 16384), b7.descriptor_limit);
    try t.expectEqual(@as(usize, 262144), b7.material_limit);
    try t.expectEqual(@as(usize, 262144), b7.profile_limit);
    try t.expectEqual(@as(usize, 65536), b7.resolved_limit);
    try t.expectEqual(@as(usize, 65536), b7.ownership_limit);
    try t.expectEqual(@as(usize, 65536), b7.mapping_limit);
    try t.expectEqual(@as(usize, 4096), b7.notes_limit);
    try t.expectEqual(@as(usize, 64), b7.boot_id_limit);
    try t.expectEqual(@as(usize, 256), b7.release_limit);
}

test "the production registry anchors no kernel, and production verify refuses a complete chain for exactly that reason" {
    // Not by construction -- by the current qualification state. Populating
    // `reviewed_kernels` is the qualification decision for a kernel and this
    // test changes when one is taken.
    try t.expectEqual(@as(usize, 0), b7.reviewed_kernels.len);
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    var s = try v617(&fx);
    try s.seal();
    const production = b7.verify(try s.input());
    try t.expectEqual(m.EvidenceState.unverifiable, production.state);
    try m.expectAdmissionGap(b7.profile_unreviewed_gap, production.admission_gap);
    // The same chain is admitted the moment a review anchors it, and by
    // nothing else: the fixture anchor is the only difference.
    try s.expectPresent(false);
}

test "B7 production registration refuses presence and requires the validated context" {
    var found = false;
    for (m.production_verifiers) |v| if (v.key == .b7_kernel_source_identity) {
        found = true;
        try t.expectEqualStrings("b7.kernel_source_identity", v.name);
        try t.expectEqual(@as(u32, 1), v.version);
        try t.expect(v.requires_context);
        try t.expect(!v.admits_present);
        try t.expectEqual(&b7.verify, v.verify);
    };
    try t.expect(found);
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    var s = try v617(&fx);
    try s.seal();
    var input = try s.input();
    input.context = null;
    const seen = b7.verify(input);
    try t.expectEqual(m.EvidenceState.unverifiable, seen.state);
    try m.expectAdmissionGap(m.context_gap, seen.admission_gap);
}

test "production classification preserves the unreviewed profile and absent vendor audit refusals" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    var s = try v617(&fx);
    const unreviewed = try s.classify();
    defer unreviewed.deinit(t.allocator);
    try t.expectEqual(m.Classification.unestablished, unreviewed.result.classification);
    try t.expectEqual(@as(usize, 1), unreviewed.result.reasons.len);
    try t.expectEqual(m.ReasonCode.evidence_admission_refused, unreviewed.result.reasons[0].code);
    try t.expectEqualStrings(b7.profile_unreviewed_gap.text, unreviewed.result.reasons[0].detail.actual.?);
    try m.verifyResult(unreviewed.result);
    s.profile.source_mode = "vendor";
    const absent = try s.classify();
    defer absent.deinit(t.allocator);
    try t.expectEqual(m.Classification.unestablished, absent.result.classification);
    try m.verifyResult(absent.result);
    try t.expectEqual(@as(usize, 1), absent.result.reasons.len);
    try t.expectEqual(m.ReasonCode.evidence_admission_refused, absent.result.reasons[0].code);
    try t.expectEqualStrings(b7.vendor_audit_gap.text, absent.result.reasons[0].detail.actual.?);
}

test "coherent probe rewrites cannot use an unchanged reviewed profile anchor" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    var s = try v617(&fx);
    try s.expectPresent(false);
    const anchor = s.registry;
    const recipes = try fx.arena.allocator().dupe(Recipe, s.recipes);
    recipes[0].bodies = &.{"io_send_zc_prep+0xff"};
    s.recipes = recipes;
    try s.seal();
    try t.expectEqualStrings(anchor[0].profile_sha256, s.registry[0].profile_sha256);
    try t.expectEqual(m.EvidenceState.malformed, b7.verifyWith(try s.input(), &anchor).state);
}

test "format map entries cannot substitute for retained matching bytes" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    var s = try v617(&fx);
    try s.expectPresent(false);
    const path = s.bundle.formats[0].path;
    for (s.artifacts.items) |*artifact| if (std.mem.eql(u8, artifact.ref.path, path)) {
        artifact.content = "changed tracefs format";
    };
    try t.expectEqual(m.EvidenceState.malformed, b7.verifyWith(try s.input(), &s.registry).state);
    try s.seal();
    for (s.artifacts.items, 0..) |artifact, i| if (std.mem.eql(u8, artifact.ref.path, s.bundle.formats[0].path)) {
        _ = s.artifacts.orderedRemove(i);
        s.descriptor_index -= 1;
        break;
    };
    try t.expectEqual(m.EvidenceState.malformed, b7.verifyWith(try s.input(), &s.registry).state);
    try s.seal();
    var sources = try fx.arena.allocator().alloc(m.artifact_reader.TestSource, 1);
    for (s.artifacts.items) |*artifact| if (std.mem.eql(u8, artifact.ref.path, s.bundle.formats[0].path)) {
        sources[0] = .{ .content = artifact.content, .fail_close = true };
        artifact.source = sources[0].source();
        break;
    };
    try t.expectEqual(m.EvidenceState.malformed, b7.verifyWith(try s.input(), &s.registry).state);
}

test "mapping definition digests must match the retained definition bytes" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    var s = try v617(&fx);
    try s.expectPresent(false);
    s.mapping_sha = other_sha;
    try s.expectState(.malformed);
    // Each digest must be checked independently; a combined mutation would
    // let either missing comparison hide behind the other.
    const a = fx.arena.allocator();
    for ([_][]const u8{ "original_definition_sha256", "installed_definition_sha256" }) |field| {
        var separate = try v617(&fx);
        const doc = try std.json.parseFromSliceLeaky(std.json.Value, a, separate.artifacts.items[11].content, .{});
        var entries = doc.object.iterator();
        try entries.next().?.value_ptr.object.put(a, field, .{ .string = other_sha });
        separate.raw_mapping = try json(a, doc);
        try separate.expectState(.malformed);
    }
}

test "the audited-tag table is the kernel note's, and every registry entry must name a tag in it" {
    try t.expectEqual(@as(usize, 2), b7.audited_tags.len);
    const v6_12 = b7.auditedTag("v6.12").?;
    const v6_17 = b7.auditedTag("v6.17").?;
    try t.expect(!v6_12.sendmsg_zc_charged);
    try t.expect(v6_17.sendmsg_zc_charged);
    try t.expectEqualStrings("io_send_zc_import", v6_12.account_functions[0]);
    try t.expectEqualStrings("io_send_zc_prep", v6_17.account_functions[0]);
    try t.expectEqualStrings(b7.account_helper, v6_12.account_functions[1]);
    try t.expectEqualStrings(b7.account_helper, v6_17.account_functions[1]);
    try t.expectEqual(@as(?b7.AuditedTag, null), b7.auditedTag("v6.13"));
    // The fixture cells agree with the table: the table is the assumption the
    // run's declaration is checked against.
    for (f.cells) |cell| try t.expectEqual(b7.auditedTag(cell.declared_upstream_tag).?.sendmsg_zc_charged, cell.expected_sendmsg_zc_charged);
    for (b7.reviewed_kernels) |entry| try t.expect(b7.auditedTag(entry.audited_upstream_tag) != null);
}

test "a v6.12 cell is admitted only with its reviewed no-charge site, and a vendor kernel only through its audit" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    var s = try v612(&fx);
    try s.expectPresent(false);
    // Without the no-charge path reviewed, the profile's opcode coverage does
    // not show what the v6.12 cell's assumption rests on.
    var without = try v612(&fx);
    without.recipes = v612_recipes[0..7];
    without.profile = try without.buildProfile();
    try without.expectGap(b7.accounting_site_gap);
    // A Debian 6.12.x kernel: vendor mode, audit present, admitted with the
    // note counted beside it.
    var vendor = try v612(&fx);
    vendor.profile.source_mode = "vendor";
    vendor.profile.source_identity = "linux-source-6.12 (6.12.30-1)";
    vendor.vendor_audit = "backport audit: io_send_zc_import unchanged from v6.12; SENDMSG_ZC path does not call io_notif_account_mem\n";
    try vendor.expectPresent(true);
    // Missing audit evidence is unestablished under the B7 ruling, distinct
    // from a retained audit whose bytes contradict the profile's digest.
    vendor.vendor_audit = null;
    vendor.profile.vendor_audit = null;
    try vendor.expectGap(b7.vendor_audit_gap);
    // A profile may still declare the expected audit digest even when its
    // file was not retained. Absence is not digest contradiction.
    vendor.profile.vendor_audit = .{ .path = "/review/vendor-audit", .sha256 = other_sha };
    try vendor.expectGap(b7.vendor_audit_gap);
    // An upstream profile that carries a vendor audit is not either.
    var upstream = try v612(&fx);
    upstream.vendor_audit = "stray audit\n";
    try upstream.expectState(.malformed);
}

// ---------------------------------------------------------------------------
// the row's declaration
// ---------------------------------------------------------------------------

test "the row's cell, not the artifact, decides which tag is judged" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    // A v6.17 kernel offered for a row declared v6.12: anchored, image-bound,
    // and the wrong cell.
    var s = try v617(&fx);
    s.manifest.row_spec.kernel_cell = "v6.12";
    try s.expectGap(b7.cell_mismatch_gap);
    // The profile's own claim about its tag changes nothing: the anchor's tag
    // is what the analyzer reviewed.
    var claim = try v617(&fx);
    claim.profile.source_identity = "v6.12";
    try claim.expectPresent(false);
    // An anchor whose tag is the row's but whose profile sits in the other
    // tag's accounting functions is the audit contradicting itself.
    var wrong_sites = try v617(&fx);
    wrong_sites.manifest.row_spec.kernel_cell = "v6.12";
    wrong_sites.anchor_tag = "v6.12";
    try wrong_sites.expectGap(b7.accounting_site_gap);
}

test "a run whose cell contradicts the audit, names no cell, or names an unaudited tag is refused as a specification defect" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    const a = fx.arena.allocator();
    var s = try v617(&fx);
    var cells = try a.dupe(m.KernelCell, &f.cells);
    cells[1].expected_sendmsg_zc_charged = false;
    s.run.kernel_cells = cells;
    try s.expectGap(b7.cell_assumption_gap);
    var missing = try v617(&fx);
    missing.run.kernel_cells = f.cells[0..1];
    try missing.expectGap(b7.undeclared_cell_gap);
    var twice = try v617(&fx);
    twice.run.kernel_cells = &.{ f.cells[1], f.cells[1] };
    try twice.expectGap(b7.undeclared_cell_gap);
    var unaudited = try v617(&fx);
    var renamed = try a.dupe(m.KernelCell, &f.cells);
    renamed[1].declared_upstream_tag = "v6.13";
    unaudited.run.kernel_cells = renamed;
    try unaudited.expectGap(b7.unaudited_tag_gap);
    // A registry entry naming a tag nobody audited is the analyzer's defect.
    var bad_anchor = try v617(&fx);
    bad_anchor.anchor_tag = "v6.13";
    try bad_anchor.expectGap(b7.unaudited_tag_gap);
}

// ---------------------------------------------------------------------------
// this boot, this image
// ---------------------------------------------------------------------------

test "the running kernel's build ID is parsed from the note stream and must be the profile's" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    const a = fx.arena.allocator();
    var s = try v617(&fx);
    s.notes = try Scenario.notesFor(a, other_build_id, true);
    try s.expectGap(b7.build_identity_gap);
    // Evidence facts are settled before the anchor is consulted: an unanchored
    // profile for the wrong image reports the image, not the anchor.
    var unanchored = try v617(&fx);
    unanchored.notes = try Scenario.notesFor(a, other_build_id, false);
    try unanchored.seal();
    const seen = b7.verifyWith(try unanchored.input(), &.{});
    try t.expectEqual(m.EvidenceState.unverifiable, seen.state);
    try m.expectAdmissionGap(b7.build_identity_gap, seen.admission_gap);
    // The GNU note alone is enough; the walk is not counting notes.
    var alone = try v617(&fx);
    alone.notes = try Scenario.notesFor(a, build_id, false);
    try alone.expectPresent(false);
    // Two GNU build-ID notes are ambiguous; a truncated stream is malformed;
    // no GNU note at all is malformed; an uppercase profile ID never matches
    // the lowercase hex the walk renders.
    var twice = try v617(&fx);
    var both: std.ArrayList(u8) = .empty;
    try both.appendSlice(a, try Scenario.notesFor(a, build_id, false));
    try both.appendSlice(a, try Scenario.notesFor(a, build_id, false));
    twice.notes = both.items;
    try twice.expectState(.malformed);
    var truncated = try v617(&fx);
    truncated.notes = s.notes[0 .. s.notes.len - 3];
    try truncated.expectState(.malformed);
    var none = try v617(&fx);
    var linux_only: std.ArrayList(u8) = .empty;
    try Scenario.note(a, &linux_only, "Linux\x00", 0x100, "\x00\x11\x06\x00");
    none.notes = linux_only.items;
    try none.expectState(.malformed);
    var upper = try v617(&fx);
    upper.profile.build_id = "0102030405060708090A0B0C0D0E0F1011121314";
    try upper.expectState(.malformed);
}

test "the kernel attempt's boot must be the arming host's boot" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    var s = try v617(&fx);
    s.boot = "5f1b6c2e-0000-4000-8000-000000000002\n";
    try s.expectGap(b7.boot_scope_gap);
    var two_lines = try v617(&fx);
    two_lines.boot = "5f1b6c2e-0000-4000-8000-000000000001\nx\n";
    try two_lines.expectState(.malformed);
    // No trailing newline is still one line.
    var bare = try v617(&fx);
    bare.boot = f.boot_id;
    try bare.expectPresent(false);
}

test "the kernel release is recorded as one bounded line and compared with nothing" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    var s = try v617(&fx);
    s.release = "5.10.0-anything\n";
    try s.expectPresent(false);
    var empty = try v617(&fx);
    empty.release = "\n";
    try empty.expectState(.malformed);
    var two = try v617(&fx);
    two.release = "6.17.0\n6.17.0\n";
    try two.expectState(.malformed);
}

// ---------------------------------------------------------------------------
// the anchor
// ---------------------------------------------------------------------------

test "anchoring is by the collected digest of the profile bytes, and a choice of anchors is refused" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    var s = try v617(&fx);
    try s.seal();
    // A registry anchoring some other digest anchors nothing here.
    const elsewhere = [_]b7.ReviewedKernel{.{ .profile_sha256 = other_sha, .audited_upstream_tag = "v6.17" }};
    var seen = b7.verifyWith(try s.input(), &elsewhere);
    try t.expectEqual(m.EvidenceState.unverifiable, seen.state);
    try m.expectAdmissionGap(b7.profile_unreviewed_gap, seen.admission_gap);
    // One byte of the reviewed profile changed is a different profile.
    var edited = try v617(&fx);
    edited.profile.notes = "annotated differently";
    try edited.seal();
    seen = b7.verifyWith(try edited.input(), &s.registry);
    try t.expectEqual(m.EvidenceState.unverifiable, seen.state);
    try m.expectAdmissionGap(b7.profile_unreviewed_gap, seen.admission_gap);
    // Two anchors for one digest, even agreeing ones, offer a choice.
    const doubled = [_]b7.ReviewedKernel{ s.registry[0], s.registry[0] };
    seen = b7.verifyWith(try s.input(), &doubled);
    try t.expectEqual(m.EvidenceState.unverifiable, seen.state);
    try m.expectAdmissionGap(b7.profile_unreviewed_gap, seen.admission_gap);
}

// ---------------------------------------------------------------------------
// the accounting site
// ---------------------------------------------------------------------------

test "account-role sites must sit in the audited functions and files, release-role sites in the completion" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    var caller = try v617(&fx);
    caller.site("acct_entry").location = "io_send_zc_import:11";
    caller.site("acct_entry").source_file = b7.net_file;
    try caller.expectGap(b7.accounting_site_gap);
    var file = try v617(&fx);
    file.site("acct_entry").source_file = b7.net_file; // the helper lives in notif.h
    try file.expectGap(b7.accounting_site_gap);
    var prep_in_header = try v617(&fx);
    prep_in_header.site("zc_bind").source_file = b7.notif_header; // binding role: unconstrained
    try prep_in_header.expectPresent(false);
    var release = try v617(&fx);
    release.site("unacct").location = "io_notif_flush:5";
    try release.expectGap(b7.accounting_site_gap);
    var release_file = try v617(&fx);
    release_file.site("retire").source_file = b7.net_file;
    try release_file.expectGap(b7.accounting_site_gap);
    var stray = try v617(&fx);
    stray.site("acct_commit").location = "io_sendmsg_zc:9";
    stray.site("acct_commit").source_file = b7.net_file;
    try stray.expectGap(b7.accounting_site_gap);
    // A no-charge site at v6.17 is not required and not refused, but it must
    // still be in net.c.
    var extra = try v612(&fx);
    extra.recipes = v612_recipes[0..];
    extra.site("msg_nocharge").source_file = b7.notif_file;
    try extra.expectGap(b7.accounting_site_gap);
}

// ---------------------------------------------------------------------------
// the reviewed profile's grammar
// ---------------------------------------------------------------------------

test "a profile the kernel tool would not have armed is malformed here" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    var synthetic = try v617(&fx);
    synthetic.profile.review.kind = "synthetic";
    try synthetic.expectState(.malformed);
    var version = try v617(&fx);
    version.profile.version = 2;
    try version.expectState(.malformed);
    var mode = try v617(&fx);
    mode.profile.source_mode = "distro";
    try mode.expectState(.malformed);
    var identity = try v617(&fx);
    identity.profile.source_identity = "  ";
    try identity.expectState(.malformed);
    var one_opcode = try v617(&fx);
    one_opcode.profile.opcode_coverage = &.{"SEND_ZC"};
    try one_opcode.expectState(.malformed);
    var same_opcode = try v617(&fx);
    same_opcode.profile.opcode_coverage = &.{ "SEND_ZC", "SEND_ZC" };
    try same_opcode.expectState(.malformed);
    var review_text = try v617(&fx);
    review_text.profile.coverage_review.every_linked_unaccount = "";
    try review_text.expectState(.malformed);
    var reviewer = try v617(&fx);
    reviewer.profile.review.reviewer = "";
    try reviewer.expectState(.malformed);
    var no_line = try v617(&fx);
    no_line.site("zc_bind").location = "io_send_zc_prep";
    try no_line.expectState(.malformed);
    var bad_line = try v617(&fx);
    bad_line.site("zc_bind").location = "io_send_zc_prep:0x12";
    try bad_line.expectState(.malformed);
    var unbound = try v617(&fx);
    unbound.site("zc_bind").source_file = "io_uring/rsrc.c";
    try unbound.expectState(.malformed);
    var role = try v617(&fx);
    role.site("zc_bind").role = "bind";
    try role.expectState(.malformed);
    // A required role missing is what `reviewed_roles` refuses.
    var missing_role = try v617(&fx);
    missing_role.recipes = &.{ v617_recipes[0], v617_recipes[1], v617_recipes[2], v617_recipes[3], v617_recipes[4], v617_recipes[5] };
    missing_role.profile = try missing_role.buildProfile();
    try missing_role.expectState(.malformed);
    var digest = try v617(&fx);
    _ = digest.profile.review.definition_sha256.map.swapRemove("retire");
    try digest.expectState(.malformed);
    var rationale = try v617(&fx);
    rationale.site("acct_out").rationale = "\n";
    try rationale.expectState(.malformed);
    var operand = try v617(&fx);
    try operand.site("acct_out").operands.map.put(fx.arena.allocator(), "result", "%ax :s32");
    try operand.expectState(.malformed);
    var absolute_source = try v617(&fx);
    absolute_source.profile.sources = &.{ .{ .file = "/io_uring/net.c", .sha256 = other_sha }, .{ .file = "io_uring/notif.h", .sha256 = other_sha }, .{ .file = "io_uring/notif.c", .sha256 = other_sha } };
    try absolute_source.expectState(.malformed);
}

// ---------------------------------------------------------------------------
// the producer's hash chain
// ---------------------------------------------------------------------------

test "the profile's hash-bound files must be the collected files, and the material must digest every one" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    var config = try v617(&fx);
    config.raw_profile = null;
    try config.seal();
    // Swap the config bytes after the profile bound the original.
    config.profile.config.sha256 = other_sha;
    config.raw_profile = try json(fx.arena.allocator(), config.profile);
    try config.expectState(.malformed);
    var audit = try v617(&fx);
    try audit.seal();
    audit.profile.accounting_audit.sha256 = other_sha;
    audit.raw_profile = try json(fx.arena.allocator(), audit.profile);
    try audit.expectState(.malformed);
    var binding = try v617(&fx);
    try binding.seal();
    binding.profile.source_binding.sha256 = other_sha;
    binding.raw_profile = try json(fx.arena.allocator(), binding.profile);
    try binding.expectState(.malformed);
    // An empty audit file binds nothing.
    var empty = try v617(&fx);
    empty.accounting_audit = "";
    try empty.expectState(.malformed);
    // The material must name the profile at the collected digest.
    var material = try v617(&fx);
    try material.seal();
    var doc = material.material;
    doc.artifacts = .{};
    try doc.artifacts.map.put(fx.arena.allocator(), b7.profile_name, other_sha);
    material.raw_material = try json(fx.arena.allocator(), doc);
    try material.expectState(.malformed);
    // A material claiming what `finalize` never writes is not that function's.
    var complete = try v617(&fx);
    complete.material.attempt_complete = true;
    try complete.expectState(.malformed);
    var nonce_text = try v617(&fx);
    nonce_text.material.attempt_nonce = "not-a-nonce";
    try nonce_text.expectState(.malformed);
    // The map keys bare archive file names and hex digests, nothing else.
    var nested = try v617(&fx);
    nested.material_extra = .{ "sub/dir.json", other_sha };
    try nested.expectState(.malformed);
    var parent = try v617(&fx);
    parent.material_extra = .{ "..", other_sha };
    try parent.expectState(.malformed);
    var digest_text = try v617(&fx);
    digest_text.material_extra = .{ "extra.json", "not-a-digest" };
    try digest_text.expectState(.malformed);
    // A material that digested a vendor audit the descriptor does not offer,
    // and a descriptor offering one the profile never hash-bound.
    var hidden_audit = try v617(&fx);
    hidden_audit.material_extra = .{ b7.vendor_audit_name, other_sha };
    try hidden_audit.expectState(.malformed);
    var unbound_audit = try v617(&fx);
    unbound_audit.vendor_audit = "an audit nobody bound\n";
    unbound_audit.profile_omits_vendor = true;
    try unbound_audit.expectState(.malformed);
    // One digest wrong in an otherwise complete map, for a required file and
    // for the vendor audit.
    var one_wrong = try v617(&fx);
    one_wrong.material_wrong_digest = b7.ownership_name;
    try one_wrong.expectState(.malformed);
    var vendor_wrong = try v612(&fx);
    vendor_wrong.profile.source_mode = "vendor";
    vendor_wrong.vendor_audit = "backport audit\n";
    vendor_wrong.material_wrong_digest = b7.vendor_audit_name;
    try vendor_wrong.expectState(.malformed);
    // The profile's own statement of the vendor audit digest must be the
    // collected one, as it must for the three other hash-bound files.
    var vendor_claim = try v612(&fx);
    vendor_claim.profile.source_mode = "vendor";
    vendor_claim.vendor_audit = "backport audit\n";
    try vendor_claim.seal();
    vendor_claim.profile.vendor_audit.?.sha256 = other_sha;
    vendor_claim.raw_profile = try json(fx.arena.allocator(), vendor_claim.profile);
    try vendor_claim.expectState(.malformed);
    // A digest of the right alphabet and the wrong length.
    var short_digest = try v617(&fx);
    short_digest.material_extra = .{ "extra.json", "ab" ** 31 };
    try short_digest.expectState(.malformed);
    // `finalize` excludes its own material from the map it writes; a map
    // that names it is not a map that function wrote.
    var self_named = try v617(&fx);
    try self_named.seal();
    const parsed = try std.json.parseFromSliceLeaky(std.json.Value, fx.arena.allocator(), self_named.artifacts.items[2].content, .{});
    var object = parsed.object;
    try object.getPtr("artifacts").?.object.put(fx.arena.allocator(), b7.material_name, .{ .string = other_sha });
    var w: std.Io.Writer.Allocating = .init(fx.arena.allocator());
    try std.json.Stringify.value(std.json.Value{ .object = object }, .{}, &w.writer);
    self_named.raw_material = w.written();
    try self_named.expectState(.malformed);
}

test "the resolver's candidate must be over this profile, this image and this disassembly" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    const a = fx.arena.allocator();
    var anchor = try v617(&fx);
    try anchor.seal();
    const doc = try std.json.parseFromSliceLeaky(std.json.Value, a, anchor.artifacts.items[9].content, .{});
    var object = doc.object;
    try object.put(a, "profile_sha256", .{ .string = other_sha });
    var w: std.Io.Writer.Allocating = .init(a);
    try std.json.Stringify.value(std.json.Value{ .object = object }, .{}, &w.writer);
    anchor.raw_resolved = w.written();
    try anchor.expectState(.malformed);
    var image = try v617(&fx);
    try image.seal();
    const doc2 = try std.json.parseFromSliceLeaky(std.json.Value, a, image.artifacts.items[9].content, .{});
    var object2 = doc2.object;
    try object2.put(a, "build_id", .{ .string = other_build_id });
    var w2: std.Io.Writer.Allocating = .init(a);
    try std.json.Stringify.value(std.json.Value{ .object = object2 }, .{}, &w2.writer);
    image.raw_resolved = w2.written();
    try image.expectState(.malformed);
    var disassembly = try v617(&fx);
    disassembly.profile.review.instruction_sha256 = other_sha;
    try disassembly.expectState(.malformed);
    // The candidate's own version and its digest grammar.
    var version = try v617(&fx);
    try version.seal();
    const doc3 = try std.json.parseFromSliceLeaky(std.json.Value, a, version.artifacts.items[9].content, .{});
    var object3 = doc3.object;
    try object3.put(a, "version", .{ .integer = 2 });
    var w3: std.Io.Writer.Allocating = .init(a);
    try std.json.Stringify.value(std.json.Value{ .object = object3 }, .{}, &w3.writer);
    version.raw_resolved = w3.written();
    try version.expectState(.malformed);
    var image_digest = try v617(&fx);
    try image_digest.seal();
    const doc4 = try std.json.parseFromSliceLeaky(std.json.Value, a, image_digest.artifacts.items[9].content, .{});
    var object4 = doc4.object;
    try object4.put(a, "image_sha256", .{ .string = "ZZ" });
    var w4: std.Io.Writer.Allocating = .init(a);
    try std.json.Stringify.value(std.json.Value{ .object = object4 }, .{}, &w4.writer);
    image_digest.raw_resolved = w4.written();
    try image_digest.expectState(.malformed);
    // attempt.run_selftest_attempt writes the separate normalization v2
    // digest here, not the reviewed source profile v1 digest.
    var material = try v617(&fx);
    material.material.profile_sha256 = other_sha;
    try material.expectPresent(false);
}

// ---------------------------------------------------------------------------
// every probe attach site
// ---------------------------------------------------------------------------

test "every installed probe is a reviewed definition under its owned name, once, with the kernel's format retained" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    // The installed line may differ from the reviewed one only in its name.
    var body = try v617(&fx);
    body.installed_body_suffix = " extra=%dx:u64";
    try body.expectState(.malformed);
    // A reviewed definition that was never installed.
    var skipped = try v617(&fx);
    skipped.skip_last_event = true;
    try skipped.expectState(.malformed);
    // One installed twice.
    var doubled = try v617(&fx);
    doubled.duplicate_event = true;
    try doubled.expectState(.malformed);
    // The mapping is keyed by the tracefs `group:event` spelling.
    var key = try v617(&fx);
    key.mapping_key_slash = true;
    try key.expectState(.malformed);
    // The owned name's index is the definition's index in the resolver's list.
    var index = try v617(&fx);
    index.wrong_event_index = true;
    try index.expectState(.malformed);
    // The kernel's format for every event is in the archive.
    var format = try v617(&fx);
    format.drop_format = try std.fmt.allocPrint(fx.arena.allocator(), "{s}_acct_entry_1.format", .{group});
    try format.expectState(.malformed);
    // A foreign group token.
    var token = try v617(&fx);
    try token.seal();
    const a = fx.arena.allocator();
    const doc = try std.json.parseFromSliceLeaky(std.json.Value, a, token.artifacts.items[10].content, .{});
    var object = doc.object;
    try object.put(a, "group", .{ .string = "zl4_notahex" });
    var w: std.Io.Writer.Allocating = .init(a);
    try std.json.Stringify.value(std.json.Value{ .object = object }, .{}, &w.writer);
    token.raw_ownership = w.written();
    try token.expectState(.malformed);
    // No events at all is nothing installed.
    var empty = try v617(&fx);
    empty.raw_ownership = "{\"group\":\"" ++ group ++ "\",\"events\":[]}\n";
    try empty.expectState(.malformed);
    // A mapping whose original site is not the definition's event.
    var site = try v617(&fx);
    try site.seal();
    const doc2 = try std.json.parseFromSliceLeaky(std.json.Value, a, site.artifacts.items[11].content, .{});
    var object2 = doc2.object;
    var entries = object2.iterator();
    const first = entries.next().?;
    try first.value_ptr.object.put(a, "original_site", .{ .string = "zl4:other" });
    var w2: std.Io.Writer.Allocating = .init(a);
    try std.json.Stringify.value(std.json.Value{ .object = object2 }, .{}, &w2.writer);
    site.raw_mapping = w2.written();
    try site.expectState(.malformed);
}

// ---------------------------------------------------------------------------
// the descriptor
// ---------------------------------------------------------------------------

test "the descriptor is this attempt's, the collector's, and names distinct keyless sources" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    var other = try v617(&fx);
    other.bundle.attempt.attempt_no = 2;
    try other.seal();
    other.bundle.attempt.attempt_no = 2;
    try other.reseal();
    try t.expectEqual(m.EvidenceState.mismatched, b7.verifyWith(try other.input(), &other.registry).state);
    // A descriptor the proxy wrote about its own kernel.
    var proxy = try v617(&fx);
    try proxy.seal();
    var artifact = proxy.artifacts.items[proxy.descriptor_index];
    artifact.ref.producer_actor_id = "proxy";
    proxy.artifacts.items[proxy.descriptor_index] = artifact;
    try t.expectEqual(m.EvidenceState.mismatched, b7.verifyWith(try proxy.input(), &proxy.registry).state);
    // A source claiming the key itself.
    var claiming = try v617(&fx);
    try claiming.seal();
    claiming.bundle.profile.evidence_keys = &.{.b7_kernel_source_identity};
    try claiming.reseal();
    try t.expectEqual(m.EvidenceState.mismatched, b7.verifyWith(try claiming.input(), &claiming.registry).state);
    // The material under the wrong clock domain, or a copied file under a
    // clock it does not have.
    var clock = try v617(&fx);
    try clock.seal();
    clock.bundle.material.clock_domain = .none;
    try clock.reseal();
    try t.expectEqual(m.EvidenceState.mismatched, b7.verifyWith(try clock.input(), &clock.registry).state);
    var copied = try v617(&fx);
    try copied.seal();
    copied.bundle.profile.clock_domain = .monotonic;
    try copied.reseal();
    try t.expectEqual(m.EvidenceState.mismatched, b7.verifyWith(try copied.input(), &copied.registry).state);
    // Two fields naming one file.
    var same = try v617(&fx);
    try same.seal();
    same.bundle.source_binding = same.bundle.accounting_audit;
    try same.reseal();
    try t.expectEqual(m.EvidenceState.mismatched, b7.verifyWith(try same.input(), &same.registry).state);
    // A file that is not in the inventory.
    var outside = try v617(&fx);
    try outside.seal();
    outside.bundle.config.path = "raw/kernel-attempt__config-other";
    try outside.reseal();
    try t.expectEqual(m.EvidenceState.mismatched, b7.verifyWith(try outside.input(), &outside.registry).state);
    // A digest the inventory did not compute.
    var forged = try v617(&fx);
    try forged.seal();
    forged.bundle.profile.sha256 = .{ .bytes = other_sha.* };
    try forged.reseal();
    try t.expectEqual(m.EvidenceState.mismatched, b7.verifyWith(try forged.input(), &forged.registry).state);
    // Wrong schema, or not JSON.
    var schema = try v617(&fx);
    try schema.seal();
    schema.bundle.schema = "zl4-a2-accounting";
    try schema.reseal();
    try t.expectEqual(m.EvidenceState.malformed, b7.verifyWith(try schema.input(), &schema.registry).state);
    var text = try v617(&fx);
    text.raw_descriptor = "present: true\n";
    try text.expectState(.malformed);
}

test "the note walk refuses a stream it cannot finish, and the profile's build ID must be lowercase even-length hex" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    const a = fx.arena.allocator();
    // A stray tail shorter than a note header.
    var tail = try v617(&fx);
    var with_tail: std.ArrayList(u8) = .empty;
    try with_tail.appendSlice(a, tail.notes);
    try with_tail.appendSlice(a, "\x00\x00\x00\x00");
    tail.notes = with_tail.items;
    try tail.expectState(.malformed);
    // A header whose name length runs past the stream.
    var overrun = try v617(&fx);
    var header: [12]u8 = undefined;
    std.mem.writeInt(u32, header[0..4], 100, .little);
    std.mem.writeInt(u32, header[4..8], 0, .little);
    std.mem.writeInt(u32, header[8..12], 3, .little);
    overrun.notes = try a.dupe(u8, &header);
    try overrun.expectState(.malformed);
    var odd = try v617(&fx);
    odd.profile.build_id = "abc";
    try odd.expectState(.malformed);
    var empty = try v617(&fx);
    empty.profile.build_id = "";
    try empty.expectState(.malformed);
}

test "profile grammar: names, roles, operands, sources and digests each have their own refusal" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    const a = fx.arena.allocator();
    // An extra site under an unknown role is refused even though every
    // required role is present.
    var weird = try v617(&fx);
    weird.recipes = &(v617_recipes ++ [_]Recipe{.{ .name = "odd", .role = "weird", .file = b7.net_file, .location = "io_send_zc_prep:50", .operands = &.{"notif=%ax:u64"}, .bodies = &.{"io_send_zc_prep+0x400"} }});
    weird.profile = try weird.buildProfile();
    try weird.expectState(.malformed);
    // A site name that is not an identifier, an empty one, and one whose
    // location lacks a function or a line.
    var spaced = try v617(&fx);
    spaced.recipes = &(v617_recipes ++ [_]Recipe{.{ .name = "bad name", .role = "bypass", .file = b7.net_file, .location = "io_send_zc_prep:50", .operands = &.{"notif=%ax:u64"}, .bodies = &.{"io_send_zc_prep+0x400"} }});
    spaced.profile = try spaced.buildProfile();
    try spaced.expectState(.malformed);
    var unnamed = try v617(&fx);
    unnamed.recipes = &(v617_recipes ++ [_]Recipe{.{ .name = "", .role = "bypass", .file = b7.net_file, .location = "io_send_zc_prep:50", .operands = &.{"notif=%ax:u64"}, .bodies = &.{"io_send_zc_prep+0x400"} }});
    unnamed.profile = try unnamed.buildProfile();
    try unnamed.expectState(.malformed);
    var no_function = try v617(&fx);
    no_function.site("zc_len").location = ":20";
    try no_function.expectState(.malformed);
    var no_number = try v617(&fx);
    no_number.site("zc_len").location = "io_send_zc_prep:";
    try no_number.expectState(.malformed);
    var spaced_function = try v617(&fx);
    spaced_function.site("zc_len").location = "io send_zc_prep:20";
    try spaced_function.expectState(.malformed);
    var bad_digest = try v617(&fx);
    try bad_digest.profile.review.definition_sha256.map.put(a, "zc_len", "zz");
    try bad_digest.expectState(.malformed);
    // Operands: none, a key that is not an identifier, an empty expression.
    var no_operands = try v617(&fx);
    no_operands.site("zc_len").operands = .{};
    try no_operands.expectState(.malformed);
    var bad_key = try v617(&fx);
    try bad_key.site("zc_len").operands.map.put(a, "1st", "%ax:u64");
    try bad_key.expectState(.malformed);
    var empty_expr = try v617(&fx);
    try empty_expr.site("zc_len").operands.map.put(a, "extra", "");
    try empty_expr.expectState(.malformed);
    // Sources: a relative escape, an absolute path, a non-hex digest, a
    // duplicate file -- each on an extra entry so that only the source rule
    // refuses it.
    const bound_sources = [_]SourceFile{ .{ .file = "io_uring/net.c", .sha256 = other_sha }, .{ .file = "io_uring/notif.h", .sha256 = other_sha }, .{ .file = "io_uring/notif.c", .sha256 = other_sha } };
    var escape = try v617(&fx);
    escape.profile.sources = &(bound_sources ++ [_]SourceFile{.{ .file = "../etc/passwd", .sha256 = other_sha }});
    try escape.expectState(.malformed);
    var absolute = try v617(&fx);
    absolute.profile.sources = &(bound_sources ++ [_]SourceFile{.{ .file = "/etc/passwd", .sha256 = other_sha }});
    try absolute.expectState(.malformed);
    var not_hex = try v617(&fx);
    not_hex.profile.sources = &(bound_sources ++ [_]SourceFile{.{ .file = "io_uring/rsrc.c", .sha256 = "zz" }});
    try not_hex.expectState(.malformed);
    var duplicate = try v617(&fx);
    duplicate.profile.sources = &(bound_sources ++ [_]SourceFile{.{ .file = "io_uring/net.c", .sha256 = other_sha }});
    try duplicate.expectState(.malformed);
    // Opcode coverage listed three times, both opcodes present.
    var three = try v617(&fx);
    three.profile.opcode_coverage = &.{ "SEND_ZC", "SENDMSG_ZC", "SEND_ZC" };
    try three.expectState(.malformed);
    // A reviewed digest for a site that does not exist.
    var extra_digest = try v617(&fx);
    try extra_digest.profile.review.definition_sha256.map.put(a, "phantom", other_sha);
    try extra_digest.expectState(.malformed);
    // A hash-bound file with no path.
    var pathless = try v617(&fx);
    pathless.profile.config.path = "";
    try pathless.expectState(.malformed);
    var vendor_pathless = try v612(&fx);
    vendor_pathless.profile.source_mode = "vendor";
    vendor_pathless.vendor_audit = "audit\n";
    vendor_pathless.profile.vendor_audit = .{ .path = "", .sha256 = "" };
    try vendor_pathless.expectState(.malformed);
}

test "attach sites: definition grammar, resolver-site bijection, mapping fields and the group token each have their own refusal" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    const a = fx.arena.allocator();
    // Definitions that are not tracefs `p:`/`r:` lines.
    var prefix_x = try v617(&fx);
    prefix_x.original_prefix = "x:";
    prefix_x.profile = try prefix_x.buildProfile();
    try prefix_x.expectState(.malformed);
    var retprobe = try v617(&fx);
    retprobe.original_prefix = "r:";
    retprobe.profile = try retprobe.buildProfile(); // separately reviewed return-probe definitions
    try retprobe.expectPresent(false);
    var mixed = try v617(&fx);
    mixed.original_prefix = "r:";
    mixed.profile = try mixed.buildProfile();
    try mixed.expectPresent(false);
    mixed.installed_prefix = "p:";
    try mixed.expectState(.malformed);
    var operandless = try v617(&fx);
    operandless.no_operands = true;
    operandless.profile = try operandless.buildProfile();
    try operandless.expectState(.malformed);
    var tabbed = try v617(&fx);
    tabbed.tab_in_body = true;
    tabbed.profile = try tabbed.buildProfile();
    try tabbed.expectState(.malformed);
    var bare = try v617(&fx);
    bare.bad_operand = true;
    bare.profile = try bare.buildProfile();
    try bare.expectState(.malformed);
    // An installed line whose event is not the name it was installed under,
    // a last event that repeats the first while every count still agrees,
    // and a mapping whose `original_site` is spelled as a path.
    var renamed = try v617(&fx);
    renamed.installed_name_mismatch = true;
    try renamed.expectState(.malformed);
    var repeated = try v617(&fx);
    repeated.duplicate_replacing_last = true;
    try repeated.expectState(.malformed);
    var spelled = try v617(&fx);
    spelled.original_site_wrong = true;
    try spelled.expectState(.malformed);
    // The owned group must be `zl4_<32 lowercase hex>` even when every event
    // is consistently named under it.
    var upper_group = try v617(&fx);
    upper_group.group_override = "zl4_0123456789ABCDEF0123456789abcdef";
    try upper_group.expectState(.malformed);
    var short_group = try v617(&fx);
    short_group.group_override = "zl4_0123456789abcdef";
    try short_group.expectState(.malformed);
    // The resolver's sites are exactly the profile's: one missing, one extra,
    // one substituted for another, one with no definitions.
    var dropped = try v617(&fx);
    dropped.drop_resolved_site = "zc_len";
    try dropped.expectState(.malformed);
    var ghost = try v617(&fx);
    ghost.ghost_site = true;
    try ghost.expectState(.malformed);
    var substituted = try v617(&fx);
    substituted.ghost_site = true;
    substituted.drop_resolved_site = "zc_len";
    try substituted.expectState(.malformed);
    var emptied = try v617(&fx);
    emptied.empty_resolved_site = "zc_len";
    try emptied.expectState(.malformed);
    // The mapping's own record of the installed line must be the installed
    // line, its digests hex, its kind stated.
    var drifted = try v617(&fx);
    drifted.mapping_installed_suffix = " ";
    try drifted.expectState(.malformed);
    var digests = try v617(&fx);
    digests.mapping_sha = "zz";
    try digests.expectState(.malformed);
    var kindless = try v617(&fx);
    kindless.mapping_kind_blank = true;
    try kindless.expectState(.malformed);
    // An event name longer than the verifier's key window is refused before
    // the window is written.
    var long = try v617(&fx);
    const long_name = try a.alloc(u8, 250);
    @memset(long_name, 'x');
    var long_recipes = try a.dupe(Recipe, &v617_recipes);
    long_recipes[1].name = long_name;
    long.recipes = long_recipes;
    long.profile = try long.buildProfile();
    try long.expectGap(b7.attach_name_bound_gap);
    const classified = try long.classify();
    defer classified.deinit(t.allocator);
    try t.expectEqual(m.Classification.invalid, classified.result.classification);
    try t.expectEqual(@as(usize, 1), classified.result.reasons.len);
    try t.expectEqual(m.ReasonCode.evidence_analyzer_limit, classified.result.reasons[0].code);
    try t.expectEqualStrings(b7.attach_name_bound_gap.text, classified.result.reasons[0].detail.actual.?);
}

test "the descriptor's producer must be an armed collector, for the descriptor and every source alike" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    // The proxy offering a descriptor over sources it also claims to have
    // produced: an armed actor, and not a collector.
    var proxy = try v617(&fx);
    proxy.producer = "proxy";
    try proxy.expectState(.mismatched);
    // An actor the arming record does not know at all.
    var stranger = try v617(&fx);
    stranger.producer = "auditor";
    try stranger.expectState(.mismatched);
    // Sources that claim the kernel as their subject, or a material frozen
    // under no clock: both are refused by the inventory's own refs, so the
    // descriptor's copies of them resolve and the role rule is what refuses.
    var kernel_subject = try v617(&fx);
    kernel_subject.source_subject = "kernel";
    try kernel_subject.expectState(.mismatched);
    var unclocked = try v617(&fx);
    unclocked.material_domain = .none;
    try unclocked.expectState(.mismatched);
}

test "a source beyond its window is a stated gap, never a judgment over a prefix" {
    var fx: Fixture = .{ .arena = .init(t.allocator) };
    defer fx.deinit();
    const a = fx.arena.allocator();
    var notes = try v617(&fx);
    const big = try a.alloc(u8, b7.notes_limit + 1);
    @memset(big, 0);
    notes.notes = big;
    try notes.expectGap(b7.source_bound_gap);
    var release = try v617(&fx);
    const long = try a.alloc(u8, b7.release_limit + 1);
    @memset(long, 'x');
    release.release = long;
    try release.expectGap(b7.source_bound_gap);
    var profile = try v617(&fx);
    const huge = try a.alloc(u8, b7.profile_limit + 1);
    @memset(huge, ' ');
    profile.raw_profile = huge;
    try profile.expectGap(b7.source_bound_gap);
    var descriptor = try v617(&fx);
    const wide = try a.alloc(u8, b7.descriptor_limit + 1);
    @memset(wide, ' ');
    descriptor.raw_descriptor = wide;
    try descriptor.expectGap(b7.source_bound_gap);
}
