//! B7: kernel source identity (section 6, amended 2026-09-10; review ruling
//! B7).
//!
//! The ruling is short and it is restated here because it decides everything
//! below: **`uname` is not source semantics**. "6.12" and "6.17" in section 6
//! name the upstream tags whose `io_uring/net.c` accounting code the companion
//! kernel note (`docs/research/2026-09-05-zero-copy-kernel-contracts.md`)
//! audited, and the load-bearing claim is the accounting *site* -- at v6.12
//! `SENDMSG_ZC` does not reach the notification accounting helper, at v6.17
//! both zero-copy opcodes charge in `io_send_zc_prep`. A release string names
//! neither of those facts. Every kernel cell must therefore record, bound to
//! the kernel that actually ran the row:
//!
//!   1. the kernel release;
//!   2. the source commit or tag the running kernel was built from;
//!   3. its config;
//!   4. the identity of the relevant `io_uring/net.c` accounting code actually
//!      running -- the notification account site and its opcode coverage;
//!   5. every probe attach site.
//!
//! An exact upstream or otherwise source-identifiable kernel is admissible
//! directly. A vendor kernel is admissible only with its source package and a
//! backport/source audit showing that the accounting site and its opcode
//! coverage match the contract's assumption for that tag; without that audit
//! the cell is `unestablished`.
//!
//! **Where the evidence comes from.** Nothing here reads `uname`, a package
//! database or a running host. The producer is `bench/kernel`, the same
//! accounting attempt A2 replays: its `resolve.py` binds a *reviewed profile*
//! -- build ID, source mode, exact source identity, hash-bound config, source
//! files and audits, and one reviewed `function:line` site per accounting
//! role -- to a boot image and its DWARF, and its `collect.py` refuses to
//! attach unless the running kernel's GNU build ID read off `/sys/kernel/notes`
//! is the profile's, then installs exactly the reviewed probe definitions and
//! archives every one of them with the tracefs format the kernel created for
//! it. `attempt.finalize` then digests every archive file into
//! `attempt-material.json`. The collector's descriptor, `b7-kernel-identity.json`,
//! names those archive files inside the judged attempt's frozen inventory plus
//! the collector's own read of `/proc/sys/kernel/osrelease` on the row's host.
//! All of them stay keyless raw evidence; only the descriptor claims the key.
//!
//! **Where the trust comes from, and why `present` is reachable.** The kernel
//! tool's README states its own trust model: *"The caller supplies the SHA256
//! of a profile approved outside this tool: a self-authored hash is not
//! independent review."* The analyzer is that caller when it reads the frozen
//! inventory, and its "outside" is its own reviewed source: `reviewed_kernels`
//! below is the registry of profile digests a review has anchored, each with
//! the upstream tag whose audited accounting semantics that kernel carries. A
//! profile is anchored by the digest the inventory computed over its exact
//! bytes at `collected`, never by a digest any artifact states about itself.
//! That is what makes this a trust *path* rather than a trust assertion: the
//! artifact's own `review.kind: "human-reviewed-kernel"` is the producer's
//! statement and is checked for grammar only; anchoring is the analyzer's.
//!
//! **The registry is empty.** No kernel has been built, reviewed and profiled
//! for Task 4. Production registration is `admits_present = false`, guarding
//! persisted results independently of replay: a result naming this verifier
//! cannot manufacture a positive. Replay still runs and its precise refusal
//! survives unchanged; the registry flag replaces only a returned positive.
//! Fixture anchors exercise the conditional admission path, not production
//! qualification. Adding an anchor and enabling production positives requires
//! review of that kernel's qualification.
//!
//! **What is bound, and to what.** The registry anchors the profile. The
//! profile's `build_id` must be the GNU build ID this verifier parses out of
//! the archived `/sys/kernel/notes` bytes itself -- the running image, not a
//! boot file. The archived `boot-id` must be the arming record's host boot, so
//! the attempt that observed the kernel is the boot the row ran on. The
//! profile's `config`, `source_binding`, `accounting_audit` and (vendor only)
//! `vendor_audit` digests must be the collected digests of the archived files,
//! and every archived file must be in the material's own digest map. The
//! registry's audited tag must be the row's declared cell tag, which is read
//! from the run's `kernel_cells` entry -- the row specification, never the
//! artifact. The profile's accounting-role sites must sit in the functions the
//! companion note audited for that tag (`audited_tags`), and a cell whose
//! assumption is that `SENDMSG_ZC` does not charge must have a reviewed
//! `no_charge` site. Every installed probe (`ownership.json`) must map
//! (`runtime-mapping.json`) onto a definition the resolver generated
//! (`input-resolved.json`) for a reviewed site, bijectively, with the
//! installed line differing from the reviewed line only in the owned event
//! name. Reviewed definition-list and mapping digests are re-derived; every
//! required format resolves through the frozen inventory and is streamed and
//! hash-checked against its material entry.
//!
//! **What this does NOT establish, first: the audit's truth.** That tag T built
//! with config C yields build ID B, and that a vendor backport's accounting
//! site matches upstream, are the reviewer's findings. The analyzer holds the
//! contract's assumption per tag and checks the profile's *enumerated* claims
//! against it -- functions, files, roles, opcode coverage -- rather than
//! reading any "matches: true"; but the finding that those functions are the
//! ones in the source that produced this image is what the review anchored,
//! and the registry entry is where that trust is spent. Nothing here reads
//! kernel source.
//!
//! **What this does NOT establish, second: charged pages.** A2 refuses on its
//! own gap and this key does not soften it. B7 is what would let a
//! version-matched probe be *called* version-matched; it is not that probe.
//!
//! **What this does NOT establish, third: that the release string means
//! anything.** `kernel_release` is required to be present, single-line and
//! bounded because section 6 says a cell records it. It is compared with
//! nothing, because there is nothing it could honestly be compared with.
//!
//! **What this does NOT establish, fourth: a live attach.** A retained tracefs
//! format is the collector's record of what the kernel exposed, not an
//! independent authentication of a host or an observation of probe hits.
//! Hit counts, sample capture and the ledger are A2's chain, not this one's.
//!
//! Retained duplication, deliberate and enumerated in `bench/EVIDENCE.md`:
//! `collect.note_build_id`'s ELF note walk, the structural half of
//! `resolve.profile_inputs`/`check_review`/`reviewed_roles`, `collect.capture`'s
//! owned-event naming and installed-definition construction, and
//! `attempt.finalize`'s archive digest map are restated here over the frozen
//! inventory. Those are the producer's own consumers, run before the archive
//! was frozen and not published in it, so a verifier that read their
//! conclusions would be reading a self-reported aggregate. This is the
//! **seventh** instance of that class in this tree; its differences are
//! enumerated there.
//!
//! Borrowed storage. These windows are consumer limits, not producer bounds:
//! the producer does not bound review text, number of sites, or definitions
//! per site. A source that exceeds its window is reported with a stated gap,
//! never judged over a truncated prefix. Format files stream through the
//! artifact reader rather than being materialized.
const std = @import("std");
const m = @import("validation_manifest.zig");

/// The collector's descriptor. Bounded, so the parser's arena is bounded.
pub const descriptor_limit = 16384;
/// `attempt-material.json`: the same window A2 reads the same file through.
pub const material_limit = 262144;
/// Consumer-selected window for profile.json; the producer does not bound
/// review text or the number of sites.
pub const profile_limit = 262144;
/// `input-resolved.json`: one generated definition list per reviewed site.
pub const resolved_limit = 65536;
/// `ownership.json`: the same definitions once more under their owned names.
pub const ownership_limit = 65536;
/// `runtime-mapping.json`: one record per installed event.
pub const mapping_limit = 65536;
/// `/sys/kernel/notes`: a handful of ELF notes. A real stream is a few hundred
/// bytes; the window is generous rather than measured, and a stream beyond it
/// is a stated gap.
pub const notes_limit = 4096;
/// `/proc/sys/kernel/random/boot_id`: 36 characters and a newline.
pub const boot_id_limit = 64;
/// `/proc/sys/kernel/osrelease`: `__NEW_UTS_LEN` is 64.
pub const release_limit = 256;

pub const schema = "zl4-b7-kernel-identity";

/// The archive-local names `bench/kernel` fixes. They are constants of the
/// producer's grammar, not descriptor fields: `finalize` keys its `artifacts`
/// map by bare file name, and a descriptor that could choose those keys could
/// choose which digest each ref is checked against.
pub const material_name = "attempt-material.json";
pub const profile_name = "profile.json";
pub const notes_name = "runtime-notes";
pub const boot_id_name = "boot-id";
pub const config_name = "config";
pub const source_binding_name = "source_binding";
pub const accounting_audit_name = "accounting_audit";
pub const vendor_audit_name = "vendor_audit";
pub const resolved_name = "input-resolved.json";
pub const ownership_name = "ownership.json";
pub const mapping_name = "runtime-mapping.json";

pub const source_bound_gap: m.AdmissionGap = .{ .text = "a source the descriptor names exceeds the bounded window this verifier reads it through", .class = .analyzer_limit };
pub const attach_name_bound_gap: m.AdmissionGap = .{ .text = "a probe attach name exceeds this analyzer's fixed name window; the retained evidence is not judged over a truncated name", .class = .analyzer_limit };
pub const unaudited_tag_gap: m.AdmissionGap = .{ .text = "the row's declared kernel cell names an upstream tag the companion kernel note did not audit, so this analyzer holds no contract assumption to judge the accounting site against", .class = .analyzer_limit };
pub const anchor_tag_gap: m.AdmissionGap = .{ .text = "the analyzer's reviewed-kernel registry names an upstream tag absent from this analyzer's audited-tag table", .class = .analyzer_limit };
pub const undeclared_cell_gap: m.AdmissionGap = .{ .text = "the row names a kernel cell the run does not declare exactly once, so there is no declared tag or accounting assumption to judge the kernel against", .class = .row_spec_incoherent };
pub const cell_assumption_gap: m.AdmissionGap = .{ .text = "the row's kernel cell declares a SENDMSG_ZC charging assumption that contradicts the companion kernel note's audit of the tag it declares", .class = .row_spec_incoherent };
pub const boot_scope_gap: m.AdmissionGap = .{ .text = "the kernel attempt that observed the running kernel was retained on a boot that is not the arming record's host boot, so it identifies some other kernel instance than the one that ran the row", .class = .unestablished };
pub const build_identity_gap: m.AdmissionGap = .{ .text = "the running kernel's GNU build ID read off /sys/kernel/notes is not the reviewed profile's, so the retained source identity describes some other kernel image than the one that ran", .class = .unestablished };
pub const profile_unreviewed_gap: m.AdmissionGap = .{ .text = "the retained kernel profile is not anchored by this analyzer's reviewed-kernel registry; its own review record is the producer's statement, a release string is not source semantics, and no reviewed kernel has been registered for any cell yet", .class = .unestablished };
pub const cell_mismatch_gap: m.AdmissionGap = .{ .text = "the anchored kernel profile carries the audited accounting semantics of a different upstream tag than the kernel cell the row declares, so the row ran on a kernel of the wrong cell", .class = .unestablished };
pub const vendor_audit_gap: m.AdmissionGap = .{ .text = "the vendor kernel's source package and backport/source audit are not retained, so its accounting semantics are unestablished for this cell", .class = .unestablished };
pub const accounting_site_gap: m.AdmissionGap = .{ .text = "the anchored profile's notification accounting sites or opcode coverage are not the ones the companion kernel note audited for the row's declared tag, so the accounting code actually running is not the contract's assumption for that cell", .class = .unestablished };

/// The kernel note's audited facts per upstream tag: the contract's assumption
/// this verifier compares a profile against. It is a table in this analyzer,
/// not a value read from any artifact. Sources: kernel-contracts note,
/// "Verified facts: accounting", items 1-4.
pub const AuditedTag = struct {
    tag: []const u8,
    /// Whether the non-fixed `SENDMSG_ZC` path reaches the notification
    /// accounting helper at this tag. v6.12: no. v6.17: yes, in prep.
    sendmsg_zc_charged: bool,
    /// Functions a reviewed account-role site may sit in: the tag's account
    /// caller and the inline helper it calls.
    account_functions: []const []const u8,
};

pub const account_helper = "io_notif_account_mem";
pub const release_function = "io_notif_tw_complete";
pub const net_file = "io_uring/net.c";
pub const notif_header = "io_uring/notif.h";
pub const notif_file = "io_uring/notif.c";

pub const audited_tags = [_]AuditedTag{
    .{ .tag = "v6.12", .sendmsg_zc_charged = false, .account_functions = &.{ "io_send_zc_import", account_helper } },
    .{ .tag = "v6.17", .sendmsg_zc_charged = true, .account_functions = &.{ "io_send_zc_prep", account_helper } },
};

pub fn auditedTag(tag: []const u8) ?AuditedTag {
    for (audited_tags) |audited| if (std.mem.eql(u8, audited.tag, tag)) return audited;
    return null;
}

/// One kernel a review has anchored: the SHA256 of the reviewed profile's
/// exact bytes -- the kernel tool's own trust anchor -- and the upstream tag
/// whose audited accounting semantics that kernel carries (for a vendor
/// kernel, the tag its backport audit matched). Grammar and bindings are
/// checked before this anchor is consulted; unanchored claims are not admitted.
pub const ReviewedKernel = struct {
    profile_sha256: []const u8,
    audited_upstream_tag: []const u8,
};

/// The production registry. **Empty**: no kernel has been built, reviewed and
/// profiled for Task 4. Adding an entry is that kernel's qualification
/// decision and is reviewed as one; it must name a tag in `audited_tags`.
pub const reviewed_kernels = [_]ReviewedKernel{};

fn anchored(registry: []const ReviewedKernel, profile_sha256: []const u8) ?ReviewedKernel {
    var found: ?ReviewedKernel = null;
    for (registry) |entry| if (std.mem.eql(u8, entry.profile_sha256, profile_sha256)) {
        // Two anchors for one digest offer a choice, and choosing is what a
        // verifier may not do.
        if (found != null) return null;
        found = entry;
    };
    return found;
}

/// The collector's descriptor. It asserts nothing about the kernel: every
/// field is a reference into the frozen inventory.
pub const Bundle = struct {
    schema: []const u8,
    schema_version: u32,
    attempt: m.AttemptId,
    /// The collector's own read of `/proc/sys/kernel/osrelease` on the row's
    /// host.
    kernel_release: m.ArtifactRef,
    /// `attempt.finalize`'s record: the digest of every other archive file.
    material: m.ArtifactRef,
    /// The reviewed profile, exactly as the kernel tool archived it.
    profile: m.ArtifactRef,
    /// The raw bytes of `/sys/kernel/notes`.
    runtime_notes: m.ArtifactRef,
    /// `/proc/sys/kernel/random/boot_id` as the kernel tool read it.
    boot_id: m.ArtifactRef,
    /// The hash-bound files the profile names.
    config: m.ArtifactRef,
    source_binding: m.ArtifactRef,
    accounting_audit: m.ArtifactRef,
    /// Present exactly when the profile's `source_mode` is `vendor`.
    vendor_audit: ?m.ArtifactRef,
    /// The resolver's output the collector was given.
    resolved: m.ArtifactRef,
    /// The owned events the collector installed.
    ownership: m.ArtifactRef,
    /// The collector's installed-to-reviewed event mapping.
    runtime_mapping: m.ArtifactRef,
    /// Actual tracefs format files, not entries asserted by the material map.
    formats: []const m.ArtifactRef = &.{},
};

const BoundedError = error{ Malformed, Unbounded };

// ---------------------------------------------------------------------------
// the producer's documents
// ---------------------------------------------------------------------------

const HashedFile = struct { path: []const u8, sha256: []const u8 };
const SourceFile = struct { file: []const u8, sha256: []const u8 };

const Site = struct {
    role: []const u8,
    source_file: []const u8,
    location: []const u8,
    rationale: []const u8,
    operands: std.json.ArrayHashMap([]const u8),
};

const Review = struct {
    kind: []const u8,
    reviewer: []const u8,
    reference: []const u8,
    instruction_sha256: []const u8,
    definition_sha256: std.json.ArrayHashMap([]const u8),
};

const CoverageReview = struct {
    parent_notification_binding: []const u8,
    sendmsg_imported_length_not_sqe_len: []const u8,
    account_refusal_and_committed_accumulation: []const u8,
    every_linked_unaccount: []const u8,
    every_linked_retirement: []const u8,
};

/// Reviewed profile v1, as `bench/kernel/README.md` specifies it. Unknown
/// fields are ignored: a reviewer may annotate; every field judged here is
/// named.
const Profile = struct {
    version: u32,
    build_id: []const u8,
    source_mode: []const u8,
    source_identity: []const u8,
    source_binding: HashedFile,
    accounting_audit: HashedFile,
    config: HashedFile,
    vendor_audit: ?HashedFile = null,
    sources: []const SourceFile,
    opcode_coverage: []const []const u8,
    coverage_review: CoverageReview,
    sites: std.json.ArrayHashMap(Site),
    review: Review,
};

/// `resolve.resolve`'s candidate, closed.
const Resolved = struct {
    version: u32,
    profile_sha256: []const u8,
    image: []const u8,
    debug: []const u8,
    source: []const u8,
    build_id: []const u8,
    image_sha256: []const u8,
    debug_sha256: []const u8,
    disassembly_sha256: []const u8,
    definitions: std.json.ArrayHashMap([]const []const u8),
};

/// `collect.capture`'s ownership record: the group token and every
/// `(name, installed definition)` it planned, in install order.
const Ownership = struct {
    group: []const u8,
    events: []const [2][]const u8,
};

const Mapping = struct {
    original_site: []const u8,
    original_definition: []const u8,
    installed_definition: []const u8,
    named_recipe: []const u8,
    kind: []const u8,
    original_definition_sha256: []const u8,
    installed_definition_sha256: []const u8,
};

/// The attempt record `finalize` hashes into the terminal. Only the digest
/// map and the two identity fields are read here; A2 judges the rest.
const Material = struct {
    attempt_nonce: []const u8,
    artifacts: std.json.ArrayHashMap([]const u8),
    attempt_complete: bool,
    authoritative: bool,
    live_qualified: bool,
    // profile_sha256 belongs to the separate normalization v2 profile.
    // B7's source profile is bound by artifacts[profile_name] and resolved.
};

// ---------------------------------------------------------------------------
// grammar
// ---------------------------------------------------------------------------

fn isLowerHex(text: []const u8, len: usize) bool {
    if (text.len != len) return false;
    for (text) |c| if (!(c >= '0' and c <= '9') and !(c >= 'a' and c <= 'f')) return false;
    return true;
}

fn isLowerHexAny(text: []const u8) bool {
    if (text.len == 0 or text.len % 2 != 0) return false;
    for (text) |c| if (!(c >= '0' and c <= '9') and !(c >= 'a' and c <= 'f')) return false;
    return true;
}

fn isIdentifier(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text, 0..) |c, i| {
        const alpha = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or c == '_';
        const digit = c >= '0' and c <= '9';
        if (!(alpha or (digit and i != 0))) return false;
    }
    return true;
}

fn nonBlank(text: []const u8) bool {
    for (text) |c| if (c != ' ' and c != '\t' and c != '\n' and c != '\r') return true;
    return false;
}

/// One line of text, bounded, no NUL, an optional single trailing newline.
fn singleLine(bytes: []const u8) ?[]const u8 {
    const text = std.mem.trimEnd(u8, bytes, "\n");
    if (text.len == 0 or text.len + 1 < bytes.len) return null;
    if (std.mem.indexOfAny(u8, text, "\n\r\x00") != null) return null;
    return text;
}

/// `collect.note_build_id`, restated: `/sys/kernel/notes` is an ELF note
/// stream, not an ELF file. Exactly one `GNU` note of type `NT_GNU_BUILD_ID`
/// (3), returned as lowercase hex into `out`.
fn noteBuildId(raw: []const u8, out: []u8) ?[]const u8 {
    var offset: usize = 0;
    var found: ?[]const u8 = null;
    while (offset < raw.len) {
        if (offset + 12 > raw.len) return null;
        const namesz = std.mem.readInt(u32, raw[offset..][0..4], .little);
        const descsz = std.mem.readInt(u32, raw[offset + 4 ..][0..4], .little);
        const kind = std.mem.readInt(u32, raw[offset + 8 ..][0..4], .little);
        offset += 12;
        const name_end = std.math.add(usize, offset, namesz) catch return null;
        if (name_end > raw.len) return null;
        const name = raw[offset..name_end];
        offset = std.math.add(usize, offset, (namesz + 3) & ~@as(u32, 3)) catch return null;
        const desc_end = std.math.add(usize, offset, descsz) catch return null;
        if (desc_end > raw.len) return null;
        const desc = raw[offset..desc_end];
        offset = std.math.add(usize, offset, (descsz + 3) & ~@as(u32, 3)) catch return null;
        if (std.mem.eql(u8, name, "GNU\x00") and kind == 3) {
            if (found != null or desc.len == 0 or desc.len * 2 > out.len) return null;
            found = std.fmt.bufPrint(out, "{x}", .{desc}) catch return null;
        }
    }
    return found;
}

const required_roles = [_][]const u8{ "binding", "imported_length", "account_entry", "account_outcome", "commit", "unaccount_loop", "retirement_loop" };
const optional_roles = [_][]const u8{ "no_charge", "bypass", "unaccount_skipped" };
const account_roles = [_][]const u8{ "account_entry", "account_outcome", "commit" };
const release_roles = [_][]const u8{ "unaccount_loop", "retirement_loop" };

fn oneOf(text: []const u8, set: []const []const u8) bool {
    for (set) |candidate| if (std.mem.eql(u8, candidate, text)) return true;
    return false;
}

/// The function part of a `function:relative-line` location, or null when
/// the location is not that shape.
fn locationFunction(location: []const u8) ?[]const u8 {
    const colon = std.mem.lastIndexOfScalar(u8, location, ':') orelse return null;
    const function = location[0..colon];
    const line = location[colon + 1 ..];
    if (function.len == 0 or line.len == 0) return null;
    // `[A-Za-z_][\w.]*`
    for (function, 0..) |c, i| {
        const alpha = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or c == '_';
        const digit = c >= '0' and c <= '9';
        if (!(alpha or (i != 0 and (digit or c == '.')))) return null;
    }
    for (line) |c| if (!(c >= '0' and c <= '9')) return null;
    return function;
}

fn hashedFileValid(file: HashedFile) bool {
    return file.path.len != 0 and isLowerHex(file.sha256, 64);
}

/// `resolve.profile_inputs`, `check_review` and `reviewed_roles`, restated for
/// their structural half: what the document must say to be a reviewed
/// profile at all. Whether what it says is true is the review's finding, and
/// the registry's anchor is where that trust is spent.
fn checkProfile(profile: Profile) bool {
    if (profile.version != 1) return false;
    if (!isLowerHexAny(profile.build_id)) return false;
    const upstream = std.mem.eql(u8, profile.source_mode, "upstream");
    const vendor = std.mem.eql(u8, profile.source_mode, "vendor");
    if (!upstream and !vendor) return false;
    if (!nonBlank(profile.source_identity)) return false;
    if (!hashedFileValid(profile.source_binding) or !hashedFileValid(profile.accounting_audit) or !hashedFileValid(profile.config)) return false;
    // A missing vendor audit is an unestablished observation handled by the
    // admission path; an upstream profile claiming one is contradictory.
    if (!vendor and profile.vendor_audit != null) return false;
    if (profile.vendor_audit) |audit| if (!hashedFileValid(audit)) return false;
    // `require(profile['sources'])` has no separate restatement: every site
    // must name a bound source below and there is at least one site, so an
    // empty list is refused there.
    for (profile.sources, 0..) |source, i| {
        if (source.file.len == 0 or source.file[0] == '/' or std.mem.indexOf(u8, source.file, "..") != null) return false;
        if (!isLowerHex(source.sha256, 64)) return false;
        for (profile.sources[0..i]) |prior| if (std.mem.eql(u8, prior.file, source.file)) return false;
    }
    // Exactly the two opcode paths, each once.
    if (profile.opcode_coverage.len != 2) return false;
    var send_zc = false;
    var sendmsg_zc = false;
    for (profile.opcode_coverage) |opcode| {
        if (std.mem.eql(u8, opcode, "SEND_ZC")) send_zc = true else if (std.mem.eql(u8, opcode, "SENDMSG_ZC")) sendmsg_zc = true else return false;
    }
    if (!send_zc or !sendmsg_zc) return false;
    inline for (@typeInfo(CoverageReview).@"struct".fields) |field| {
        if (!nonBlank(@field(profile.coverage_review, field.name))) return false;
    }
    if (!std.mem.eql(u8, profile.review.kind, "human-reviewed-kernel")) return false;
    if (!nonBlank(profile.review.reviewer) or !nonBlank(profile.review.reference)) return false;
    // `instruction_sha256`'s hex grammar is checked where it is bound: it must
    // equal the resolver's `disassembly_sha256`, which is checked for grammar.
    // Sites: valid names, known roles, hash-bound source files, explicit
    // `function:relative-line` locations, one reviewed definition digest per
    // site and no digest for a site that does not exist. An empty site map
    // needs no rule of its own: the seven required roles are then all missing.
    if (profile.review.definition_sha256.map.count() != profile.sites.map.count()) return false;
    var seen = [_]bool{false} ** required_roles.len;
    var sites = profile.sites.map.iterator();
    while (sites.next()) |entry| {
        const name = entry.key_ptr.*;
        const site = entry.value_ptr.*;
        if (!isIdentifier(name)) return false;
        var known = false;
        for (required_roles, 0..) |role, i| if (std.mem.eql(u8, role, site.role)) {
            known = true;
            seen[i] = true;
        };
        if (!known and !oneOf(site.role, &optional_roles)) return false;
        if (!nonBlank(site.rationale)) return false;
        var bound = false;
        for (profile.sources) |source| bound = bound or std.mem.eql(u8, source.file, site.source_file);
        if (!bound) return false;
        if (locationFunction(site.location) == null) return false;
        if (site.operands.map.count() == 0) return false;
        var operands = site.operands.map.iterator();
        while (operands.next()) |operand| {
            if (!isIdentifier(operand.key_ptr.*) or operand.value_ptr.*.len == 0) return false;
            if (std.mem.indexOfAny(u8, operand.value_ptr.*, " \t\n\r") != null) return false;
        }
        const digest = profile.review.definition_sha256.map.get(name) orelse return false;
        if (!isLowerHex(digest, 64)) return false;
    }
    for (seen) |present| if (!present) return false;
    return true;
}

/// The contract's assumption for the row's tag, checked against the profile's
/// enumerated sites. The account-role sites must sit in the tag's audited
/// account caller or the inline helper, in the files that define them; the
/// release-role sites in `io_notif_tw_complete`; and a tag at which
/// `SENDMSG_ZC` does not charge must have a reviewed `no_charge` site in
/// `io_uring/net.c`, because "opcode coverage" for that cell is the no-charge
/// path itself.
fn accountingSitesMatch(profile: Profile, audited: AuditedTag) bool {
    var no_charge = false;
    var sites = profile.sites.map.iterator();
    while (sites.next()) |entry| {
        const site = entry.value_ptr.*;
        const function = locationFunction(site.location) orelse return false;
        if (oneOf(site.role, &account_roles)) {
            if (!oneOf(function, audited.account_functions)) return false;
            const helper = std.mem.eql(u8, function, account_helper);
            if (!std.mem.eql(u8, site.source_file, if (helper) notif_header else net_file)) return false;
        } else if (oneOf(site.role, &release_roles)) {
            if (!std.mem.eql(u8, function, release_function)) return false;
            if (!std.mem.eql(u8, site.source_file, notif_file)) return false;
        } else if (std.mem.eql(u8, site.role, "no_charge")) {
            if (!std.mem.eql(u8, site.source_file, net_file)) return false;
            no_charge = true;
        }
    }
    return audited.sendmsg_zc_charged or no_charge;
}

/// `resolve.definitions`' line grammar, restated: `p:` or `r:`, an event
/// path, a probe location, and at least one `name=expression` operand.
/// Returns the event path.
fn definitionEvent(definition: []const u8) ?[]const u8 {
    if (definition.len < 4 or (definition[0] != 'p' and definition[0] != 'r') or definition[1] != ':') return null;
    var it = std.mem.tokenizeScalar(u8, definition, ' ');
    // The prefix test above guarantees the head starts at byte 0.
    const head = it.next() orelse return null;
    _ = it.next() orelse return null; // probe location
    var operands: usize = 0;
    while (it.next()) |field| {
        const eq = std.mem.indexOfScalar(u8, field, '=') orelse return null;
        if (eq == 0 or eq + 1 == field.len) return null;
        operands += 1;
    }
    if (operands == 0) return null;
    if (std.mem.indexOfAny(u8, definition, "\n\r\t") != null) return null;
    return head[2..];
}

/// `collect.capture`'s installed line: the reviewed definition with its event
/// replaced by the owned name, and nothing else changed.
fn installedMatches(original: []const u8, installed: []const u8, name: []const u8) bool {
    const original_event = definitionEvent(original) orelse return false;
    const installed_event = definitionEvent(installed) orelse return false;
    if (!std.mem.eql(u8, installed_event, name)) return false;
    if (installed[0] != original[0]) return false;
    const original_body = original[2 + original_event.len ..];
    const installed_body = installed[2 + installed_event.len ..];
    return std.mem.eql(u8, original_body, installed_body);
}

/// `collect.capture`'s owned-event naming, restated: `zl4_<32 hex>` for the
/// group and `<group>/<group>_<site>_<index>` for every event.
fn ownedName(buffer: []u8, group: []const u8, site: []const u8, index: usize) ?[]const u8 {
    return std.fmt.bufPrint(buffer, "{s}/{s}_{s}_{d}", .{ group, group, site, index }) catch null;
}

fn groupValid(group: []const u8) bool {
    return group.len == 36 and std.mem.startsWith(u8, group, "zl4_") and isLowerHex(group[4..], 32);
}

fn formatName(buffer: []u8, name: []const u8) ?[]const u8 {
    const slash = std.mem.indexOfScalar(u8, name, '/') orelse return null;
    return std.fmt.bufPrint(buffer, "{s}.format", .{name[slash + 1 ..]}) catch null;
}

/// Reproduce resolve.encoded's list encoding (two-space indentation,
/// ensure_ascii, trailing newline), streaming it into SHA256. Definitions are
/// already retained in the bounded resolver document; no source tree is needed.
fn definitionListMatches(definitions: []const []const u8, expected: []const u8) bool {
    var buffer: [1024]u8 = undefined;
    var hashing = std.Io.Writer.Hashing(std.crypto.hash.sha2.Sha256).init(&buffer);
    std.json.Stringify.value(definitions, .{ .whitespace = .indent_2, .escape_unicode = true }, &hashing.writer) catch return false;
    hashing.writer.writeByte('\n') catch return false;
    hashing.writer.flush() catch return false;
    var digest: [32]u8 = undefined;
    hashing.hasher.final(&digest);
    const hex = std.fmt.bytesToHex(digest, .lower);
    return std.mem.eql(u8, &hex, expected);
}

/// Installed probes are bound to reviewed definition-list hashes and mapping
/// hashes. Every expected tracefs format resolves to actual frozen bytes.
fn checkAttachSites(profile: Profile, resolved: Resolved, ownership: Ownership, mapping: std.json.ArrayHashMap(Mapping), material: Material, bundle: Bundle, context: *const m.AttemptContext) error{Unbounded}!bool {
    if (!groupValid(ownership.group)) return false;
    // The resolver generated at least one definition for exactly the reviewed
    // sites, none twice. Nothing installed at all is then refused by the
    // count below, since at least one site exists; a definition's own grammar
    // is checked where it is bound to an installed line.
    if (resolved.definitions.map.count() != profile.sites.map.count()) return false;
    var expected: usize = 0;
    var definitions = resolved.definitions.map.iterator();
    while (definitions.next()) |entry| {
        if (profile.sites.map.get(entry.key_ptr.*) == null) return false;
        if (entry.value_ptr.*.len == 0) return false;
        const reviewed_digest = profile.review.definition_sha256.map.get(entry.key_ptr.*) orelse return false;
        if (!definitionListMatches(entry.value_ptr.*, reviewed_digest)) return false;
        // `resolve.definitions` refuses a duplicate definition. Restated as a
        // second barrier with no natural input: a duplicated definition's
        // second instance can only be installed under a name whose index the
        // first-match rule below will not produce.
        for (entry.value_ptr.*, 0..) |definition, i| {
            for (entry.value_ptr.*[0..i]) |prior| if (std.mem.eql(u8, prior, definition)) return false;
        }
        expected += entry.value_ptr.*.len;
    }
    if (ownership.events.len != expected or mapping.map.count() != expected or bundle.formats.len != expected) return false;
    var name_buffer: [256]u8 = undefined;
    var key_buffer: [256]u8 = undefined;
    var format_buffer: [256]u8 = undefined;
    for (ownership.events, 0..) |event, i| {
        const name = event[0];
        const installed = event[1];
        for (ownership.events[0..i]) |prior| if (std.mem.eql(u8, prior[0], name)) return false;
        // The mapping key is the tracefs `group:event` spelling of the name.
        // The length guard is what keeps the copy below in bounds.
        if (name.len > key_buffer.len) return error.Unbounded;
        const key = key_buffer[0..name.len];
        @memcpy(key, name);
        std.mem.replaceScalar(u8, key, '/', ':');
        const mapped = mapping.map.get(key) orelse return false;
        if (!std.mem.eql(u8, mapped.installed_definition, installed)) return false;
        if (!installedMatches(mapped.original_definition, installed, name)) return false;
        const original_event = definitionEvent(mapped.original_definition) orelse return false;
        // `original_site` is the reviewed event in `group:event` spelling.
        if (mapped.original_site.len != original_event.len) return false;
        for (mapped.original_site, original_event) |a, b| if (a != (if (b == '/') @as(u8, ':') else b)) return false;
        // The reviewed site this event is an instance of, and its index in
        // the resolver's list, must produce exactly this owned name.
        // The list was checked duplicate-free above, so the first match is
        // the only one.
        const site_definitions = resolved.definitions.map.get(mapped.named_recipe) orelse return false;
        var index: ?usize = null;
        for (site_definitions, 0..) |definition, j| if (index == null and std.mem.eql(u8, definition, mapped.original_definition)) {
            index = j;
        };
        const j = index orelse return false;
        const owned = ownedName(&name_buffer, ownership.group, mapped.named_recipe, j) orelse return error.Unbounded;
        if (!std.mem.eql(u8, owned, name)) return false;
        const original_digest = m.sha256Hex(mapped.original_definition);
        const installed_digest = m.sha256Hex(installed);
        if (!std.mem.eql(u8, mapped.original_definition_sha256, original_digest.slice()) or
            !std.mem.eql(u8, mapped.installed_definition_sha256, installed_digest.slice())) return false;
        for (ownership.events[0..i]) |prior| {
            const prior_key = key_buffer[0..prior[0].len];
            @memcpy(prior_key, prior[0]);
            std.mem.replaceScalar(u8, prior_key, '/', ':');
            const prior_mapping = mapping.map.get(prior_key) orelse return false;
            if (std.mem.eql(u8, prior_mapping.original_site, mapped.original_site)) return false;
        }
        if (!nonBlank(mapped.kind)) return false;
        // The canonical collector flattens kernel-attempt/<name> to this raw
        // path. Resolve actual bytes, not just the producer's digest-map claim.
        const format = formatName(&format_buffer, name) orelse return false;
        var path_buffer: [512]u8 = undefined;
        const path = std.fmt.bufPrint(&path_buffer, "raw/kernel-attempt__{s}", .{format}) catch return false;
        var found: ?m.ArtifactRef = null;
        for (bundle.formats) |ref| if (std.mem.eql(u8, ref.path, path)) {
            if (found != null) return false;
            found = ref;
        };
        const ref = found orelse return false;
        if (!sourceRole(ref, bundle.material.producer_actor_id, .none) or ref.bytes == 0 or
            !materialBinds(material, format, ref)) return false;
        const source = context.resolve(ref) catch return false;
        var reader = source.open() catch return false;
        defer reader.close() catch {};
        const measured = m.artifact_reader.digest(&reader) catch return false;
        reader.close() catch return false;
        const hex = std.fmt.bytesToHex(measured.hash, .lower);
        if (measured.bytes != ref.bytes or !std.mem.eql(u8, &hex, ref.sha256.slice())) return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// provenance
// ---------------------------------------------------------------------------

/// The arming record's entry for `actor_id`, or null when it is absent or
/// declared more than once. The duplicate test is a second barrier with no
/// natural input -- the arming record is validated before a context exists --
/// and is kept as the six other verifiers keep it.
fn actor(arming: m.Arming, actor_id: []const u8) ?m.Actor {
    var found: ?m.Actor = null;
    for (arming.actors) |a| if (std.mem.eql(u8, a.actor_id, actor_id)) {
        if (found != null) return null;
        found = a;
    };
    return found;
}

/// A source named by the descriptor: retained without claiming any key.
fn sourceRole(ref: m.ArtifactRef, producer: []const u8, domain: m.ClockDomain) bool {
    return ref.clock_domain == domain and ref.role == .evidence and
        ref.evidence_keys.len == 0 and ref.subject_actor_ids.len == 1 and
        std.mem.eql(u8, ref.subject_actor_ids[0], "collector") and
        std.mem.eql(u8, ref.producer_actor_id, producer);
}

fn readBounded(source: m.ArtifactInput, buffer: []u8) BoundedError![]const u8 {
    var reader = source.open() catch return error.Malformed;
    // `artifact_reader.bounded` performs the close check on its success paths;
    // the defer only releases a reader it left open (`FileTooLarge`).
    defer reader.close() catch {};
    return m.artifact_reader.bounded(&reader, buffer) catch |err| switch (err) {
        error.FileTooLarge => error.Unbounded,
        else => error.Malformed,
    };
}

/// The material's digest for an archive file must be the collected digest of
/// the ref the descriptor offers for it, and the map must name it at all.
fn materialBinds(material: Material, name: []const u8, ref: m.ArtifactRef) bool {
    const digest = material.artifacts.map.get(name) orelse return false;
    return std.mem.eql(u8, digest, ref.sha256.slice());
}

/// The row's kernel cell, from the run's declaration rather than any artifact.
fn declaredCell(context: *const m.AttemptContext) ?m.KernelCell {
    var found: ?m.KernelCell = null;
    for (context.run.kernel_cells) |cell| if (std.mem.eql(u8, cell.key, context.manifest.row_spec.kernel_cell)) {
        if (found != null) return null;
        found = cell;
    };
    return found;
}

// ---------------------------------------------------------------------------
// admission
// ---------------------------------------------------------------------------

/// Section 6 as amended, B7: the running kernel's source identity, bound to
/// the cell. Production admission goes through `reviewed_kernels`.
pub fn verify(input: m.VerifyInput) m.VerifyOutcome {
    return verifyWith(input, &reviewed_kernels);
}

/// The registry is a parameter so the admission path is exercised by tests
/// against a fixture anchor; production has exactly one registry.
pub fn verifyWith(input: m.VerifyInput, registry: []const ReviewedKernel) m.VerifyOutcome {
    const context = input.context orelse return .{ .state = .unverifiable, .admission_gap = m.context_gap };
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var descriptor_buffer: [descriptor_limit]u8 = undefined;
    const descriptor = readBounded(input.artifact, &descriptor_buffer) catch |err| switch (err) {
        error.Unbounded => return .{ .state = .unverifiable, .admission_gap = source_bound_gap },
        error.Malformed => return .{ .state = .malformed },
    };
    const bundle = m.parseStrictLeaky(Bundle, a, descriptor, schema) catch return .{ .state = .malformed };
    if (!bundle.attempt.eql(context.manifest.attempt)) return .{ .state = .mismatched };

    // The descriptor is the collector's.
    const collector = actor(context.arming, input.artifact.ref.producer_actor_id) orelse return .{ .state = .mismatched };
    if (!std.mem.eql(u8, collector.role, "collector")) return .{ .state = .mismatched };

    const optional_refs = [_]?m.ArtifactRef{
        bundle.kernel_release, bundle.material,  bundle.profile,         bundle.runtime_notes,
        bundle.boot_id,        bundle.config,    bundle.source_binding,  bundle.accounting_audit,
        bundle.resolved,       bundle.ownership, bundle.runtime_mapping, bundle.vendor_audit,
    };
    var refs: [optional_refs.len]m.ArtifactRef = undefined;
    var count: usize = 0;
    for (optional_refs) |maybe| if (maybe) |ref| {
        refs[count] = ref;
        count += 1;
    };
    const named = refs[0..count];
    for (named, 0..) |ref, i| {
        // The material carries CLOCK_MONOTONIC observation times; every other
        // source is a copied file with no observation of its own.
        const domain: m.ClockDomain = if (i == 1) .monotonic else .none;
        if (!sourceRole(ref, collector.actor_id, domain)) return .{ .state = .mismatched };
        // A second barrier with no natural input: a descriptor naming itself
        // is keyed and kernel-subject, which the role test already refused.
        if (std.mem.eql(u8, ref.path, input.artifact.ref.path)) return .{ .state = .mismatched };
        for (named[0..i]) |prior| if (std.mem.eql(u8, prior.path, ref.path)) return .{ .state = .mismatched };
        // Every hash-bound audit file is a file: an empty one binds nothing.
        if (ref.bytes == 0) return .{ .state = .malformed };
    }

    var inputs: [optional_refs.len]m.ArtifactInput = undefined;
    for (named, 0..) |ref, i| inputs[i] = context.resolve(ref) catch return .{ .state = .mismatched };

    // Windows, in the order of `optional_refs`; the audit files are not read.
    const material_buffer = a.alloc(u8, material_limit) catch return .{ .state = .malformed };
    const profile_buffer = a.alloc(u8, profile_limit) catch return .{ .state = .malformed };
    const resolved_buffer = a.alloc(u8, resolved_limit) catch return .{ .state = .malformed };
    const ownership_buffer = a.alloc(u8, ownership_limit) catch return .{ .state = .malformed };
    const mapping_buffer = a.alloc(u8, mapping_limit) catch return .{ .state = .malformed };
    var release_buffer: [release_limit]u8 = undefined;
    var notes_buffer: [notes_limit]u8 = undefined;
    var boot_buffer: [boot_id_limit]u8 = undefined;
    const reads = [_]struct { index: usize, buffer: []u8 }{
        .{ .index = 0, .buffer = &release_buffer },
        .{ .index = 1, .buffer = material_buffer },
        .{ .index = 2, .buffer = profile_buffer },
        .{ .index = 3, .buffer = &notes_buffer },
        .{ .index = 4, .buffer = &boot_buffer },
        .{ .index = 8, .buffer = resolved_buffer },
        .{ .index = 9, .buffer = ownership_buffer },
        .{ .index = 10, .buffer = mapping_buffer },
    };
    var bytes: [reads.len][]const u8 = undefined;
    for (reads, &bytes) |read, *slot| {
        slot.* = readBounded(inputs[read.index], read.buffer) catch |err| switch (err) {
            error.Unbounded => return .{ .state = .unverifiable, .admission_gap = source_bound_gap },
            error.Malformed => return .{ .state = .malformed },
        };
    }
    const release_bytes = bytes[0];
    const material_bytes = bytes[1];
    const profile_bytes = bytes[2];
    const notes_bytes = bytes[3];
    const boot_bytes = bytes[4];
    const resolved_bytes = bytes[5];
    const ownership_bytes = bytes[6];
    const mapping_bytes = bytes[7];

    // 1. The kernel release: recorded, single-line, bounded; compared with
    // nothing.
    _ = singleLine(release_bytes) orelse return .{ .state = .malformed };

    const material = std.json.parseFromSliceLeaky(Material, a, material_bytes, .{ .ignore_unknown_fields = true }) catch return .{ .state = .malformed };
    if (!isLowerHex(material.attempt_nonce, 32)) return .{ .state = .malformed };
    if (material.attempt_complete or material.authoritative or material.live_qualified) return .{ .state = .malformed };
    var entries = material.artifacts.map.iterator();
    while (entries.next()) |entry| {
        const name = entry.key_ptr.*;
        if (name.len == 0 or std.mem.indexOfAny(u8, name, "/\\") != null) return .{ .state = .malformed };
        if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return .{ .state = .malformed };
        if (!isLowerHex(entry.value_ptr.*, 64)) return .{ .state = .malformed };
    }
    if (material.artifacts.map.get(material_name) != null) return .{ .state = .malformed };
    // The producer's own hash chain: every archive file the descriptor offers
    // is one the material digested, at the digest the inventory computed.
    const bound = [_]struct { name: []const u8, ref: m.ArtifactRef }{
        .{ .name = profile_name, .ref = bundle.profile },
        .{ .name = notes_name, .ref = bundle.runtime_notes },
        .{ .name = boot_id_name, .ref = bundle.boot_id },
        .{ .name = config_name, .ref = bundle.config },
        .{ .name = source_binding_name, .ref = bundle.source_binding },
        .{ .name = accounting_audit_name, .ref = bundle.accounting_audit },
        .{ .name = resolved_name, .ref = bundle.resolved },
        .{ .name = ownership_name, .ref = bundle.ownership },
        .{ .name = mapping_name, .ref = bundle.runtime_mapping },
    };
    for (bound) |b| if (!materialBinds(material, b.name, b.ref)) return .{ .state = .malformed };
    if (bundle.vendor_audit) |audit| {
        if (!materialBinds(material, vendor_audit_name, audit)) return .{ .state = .malformed };
    }

    const profile = std.json.parseFromSliceLeaky(Profile, a, profile_bytes, .{ .ignore_unknown_fields = true }) catch return .{ .state = .malformed };
    if (!checkProfile(profile)) return .{ .state = .malformed };
    // 3. The config, and the audits, are the files the profile hash-binds.
    if (!std.mem.eql(u8, profile.config.sha256, bundle.config.sha256.slice())) return .{ .state = .malformed };
    if (!std.mem.eql(u8, profile.source_binding.sha256, bundle.source_binding.sha256.slice())) return .{ .state = .malformed };
    if (!std.mem.eql(u8, profile.accounting_audit.sha256, bundle.accounting_audit.sha256.slice())) return .{ .state = .malformed };
    const vendor = std.mem.eql(u8, profile.source_mode, "vendor");
    if (bundle.vendor_audit != null and profile.vendor_audit == null) return .{ .state = .malformed };
    if (!vendor and material.artifacts.map.get(vendor_audit_name) != null) return .{ .state = .malformed };
    if (vendor and (profile.vendor_audit == null or bundle.vendor_audit == null)) return .{ .state = .unverifiable, .admission_gap = vendor_audit_gap };
    if (profile.vendor_audit) |audit| if (!std.mem.eql(u8, audit.sha256, bundle.vendor_audit.?.sha256.slice())) return .{ .state = .malformed };

    const resolved = std.json.parseFromSliceLeaky(Resolved, a, resolved_bytes, .{}) catch return .{ .state = .malformed };
    if (resolved.version != 1) return .{ .state = .malformed };
    // The source-profile anchor is the resolver's digest of profile.json.
    // material.profile_sha256 names normalization-profile.json instead and
    // is deliberately not used as a source-identity binding.
    const profile_sha256 = bundle.profile.sha256.slice();
    if (!std.mem.eql(u8, resolved.profile_sha256, profile_sha256)) return .{ .state = .malformed };
    if (!std.mem.eql(u8, resolved.build_id, profile.build_id)) return .{ .state = .malformed };
    if (!isLowerHex(resolved.image_sha256, 64) or !isLowerHex(resolved.debug_sha256, 64) or !isLowerHex(resolved.disassembly_sha256, 64)) return .{ .state = .malformed };
    if (!std.mem.eql(u8, resolved.disassembly_sha256, profile.review.instruction_sha256)) return .{ .state = .malformed };

    // 5. Every probe attach site.
    const ownership = std.json.parseFromSliceLeaky(Ownership, a, ownership_bytes, .{}) catch return .{ .state = .malformed };
    const mapping = std.json.parseFromSliceLeaky(std.json.ArrayHashMap(Mapping), a, mapping_bytes, .{}) catch return .{ .state = .malformed };
    const attach_valid = checkAttachSites(profile, resolved, ownership, mapping, material, bundle, context) catch
        return .{ .state = .unverifiable, .admission_gap = attach_name_bound_gap };
    if (!attach_valid) return .{ .state = .malformed };

    // The row's own declaration, before the evidence is judged against it.
    const cell = declaredCell(context) orelse return .{ .state = .unverifiable, .admission_gap = undeclared_cell_gap };
    const audited = auditedTag(cell.declared_upstream_tag) orelse return .{ .state = .unverifiable, .admission_gap = unaudited_tag_gap };
    if (cell.expected_sendmsg_zc_charged != audited.sendmsg_zc_charged) return .{ .state = .unverifiable, .admission_gap = cell_assumption_gap };

    // This boot, this image.
    const boot_id = singleLine(boot_bytes) orelse return .{ .state = .malformed };
    if (!std.mem.eql(u8, boot_id, context.arming.host.boot_id)) return .{ .state = .unverifiable, .admission_gap = boot_scope_gap };
    var build_id_buffer: [notes_limit * 2]u8 = undefined;
    const running = noteBuildId(notes_bytes, &build_id_buffer) orelse return .{ .state = .malformed };
    if (!std.mem.eql(u8, running, profile.build_id)) return .{ .state = .unverifiable, .admission_gap = build_identity_gap };

    // 2. The source identity: anchored by this analyzer, or unestablished.
    const anchor = anchored(registry, profile_sha256) orelse return .{ .state = .unverifiable, .admission_gap = profile_unreviewed_gap };
    // A registry entry naming a tag nobody audited is an analyzer defect, and
    // the row is not the thing that is wrong.
    if (auditedTag(anchor.audited_upstream_tag) == null) return .{ .state = .unverifiable, .admission_gap = anchor_tag_gap };
    if (!std.mem.eql(u8, anchor.audited_upstream_tag, cell.declared_upstream_tag)) return .{ .state = .unverifiable, .admission_gap = cell_mismatch_gap };

    // 4. The accounting code actually running, against the contract's
    // assumption for the cell.
    if (!accountingSitesMatch(profile, audited)) return .{ .state = .unverifiable, .admission_gap = accounting_site_gap };

    // Reached only by a self-consistent, boot- and image-bound, anchored
    // profile whose sites are the audited ones and whose every probe was
    // installed as reviewed. A vendor kernel got here through its audit, and
    // that is reported beside the admission rather than folded into it.
    return .{ .state = .present, .vendor_kernel_audited = @intFromBool(vendor) };
}

test {
    _ = @import("validation_b7_test.zig");
}
