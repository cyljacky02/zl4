//! B6: creator-thread initial-user-namespace attestation (§6, amended
//! 2026-09-10).
//!
//! §6's amendment fixes both the subject and the chain. The subject is **the
//! creator thread** -- the thread that executed `io_uring_setup`, which is
//! where the kernel evaluates the `CAP_IPC_LOCK` check -- and not the process
//! in general. The chain is three legs:
//!
//!   1. the creator-thread setup snapshot, with its TID;
//!   2. that thread's user-namespace handle (`/proc/<pid>/task/<tid>/ns/user`
//!      device and inode), read by the external collector while the thread is
//!      alive and correlated to the snapshot;
//!   3. an **independently authenticated** reference for the host's initial
//!      user namespace, with the collector's retained record of why its own
//!      procfs view is the host's.
//!
//! A break anywhere makes every cell whose meaning depends on the accounting
//! bypass `unestablished`, and even a complete positive chain is conditional
//! capability evidence: it observes no `ns_capable_noaudit()` result and no
//! security-hook outcome, and no bypass Boolean is derived from it. ADR-0025
//! governs the shape of the observation: a refused `NS_GET_PARENT` is a
//! resolved observation and not membership, so nothing here reads a parent
//! chain and nothing infers membership from a process's own claim about
//! itself.
//!
//! The collector's descriptor names, per subject, four raw artifacts inside
//! the judged attempt's collected inventory: the creator capture
//! (`creator-observation.json` for an original proxy, `replacement-startup.json`
//! for a replacement incarnation, whose `creator_observation` member is the
//! same document), the signed reference (`host-reference.json`), the
//! collection context (`reference-context.json`) and the unsigned host
//! topology (`host-topology.json`). All four stay keyless raw evidence; only
//! the descriptor claims the key, exactly as A3's descriptor does over the two
//! FIN exports, A6's over the archive, A5's over the interval journals and
//! A2's over the accounting attempt.
//!
//! **The verifier is registered with `admits_present = false`, and that is a
//! statement about the evidence rather than about the verifier.** Leg 3 is an
//! *authenticated* reference. `bench/collect/host_reference.py` is explicit
//! that authentication comes only from an operator-provisioned, externally
//! selected signer/verifier adapter, that the key is never copied into the
//! artifact, and that anyone holding the HMAC key can attest. So the key is
//! deliberately not retained with the row -- retaining it would let any holder
//! of the row forge the attestation -- and an analyzer re-reading the frozen
//! inventory has no trust path to the signature at all. The collector's own
//! statement that it authenticated the reference is a verdict the producer
//! derived, and reading it would be reading a self-reported aggregate. Leg 3
//! is therefore unestablished *to this analyzer* for every artifact it can be
//! handed, so `present` is unreachable and the registry records that, which is
//! what stops a forged result from citing this verifier's name and version to
//! authorize one. That hole was found and closed once already for the A3
//! scaffold.
//!
//! **It is not a scaffold.** Everything the frozen evidence can settle is
//! settled here, on the evidence's own terms, and a contradictory chain is
//! rejected before the refusal is reached:
//!
//! * `creator_observer.matched_observation`'s transcript grammar is restated
//!   over the retained capture: dense sequence numbering, non-decreasing
//!   observation times, a terminal `detach-complete`, and per attempt the
//!   exact four-row `setup-entry-stop` / `namespace-read` / `syscall-resume` /
//!   `setup-exit-stop` bracket, each row owned by the attempt's own TID, with
//!   syscall 425, a zero-signal resume, exactly one intervening syscall-exit
//!   stop for that thread, and the namespace read bracketed inside the entry
//!   and the resume. A capture that contradicts that grammar is `malformed`.
//! * `host_reference._payload`'s structural rules are restated over the signed
//!   reference, and `host_reference.reference_matches`'s context rules over
//!   the retained collection context: the bounded validity window, the
//!   observation inside it, and the collection time inside the window it was
//!   taken in.
//! * The producer's own hash chain is checked end to end:
//!   `reference.provenance.topology_sha256` must be the topology reference's
//!   collected digest, resolved through `AttemptContext.resolve`, so a
//!   descriptor naming a file that is not in the inventory resolves to
//!   nothing at all.
//! * `reference_session.authenticate_response`'s namespace equality is
//!   restated: the signed reference's `device_major_minor`/`inode` must be the
//!   Linux `dev_t` decomposition of the namespace handle the collector
//!   actually held.
//!
//! **The leg the standing gap is about.** The authenticated reference's
//! `binding.subject` is a five-field task incarnation, and it must be the
//! creator thread this capture observed -- boot, procfs view, TGID, TID and
//! start ticks. A reference acquired for one incarnation therefore cannot
//! attest another, which is exactly the rule that stops the original proxy's
//! reference being copied onto a replacement incarnation. The acquisition half
//! acquires a replacement-specific reference inside the replacement's own
//! gated startup window and routes it beside the replacement's capture; a
//! reference whose binding names a different thread is refused here with
//! `attestation_binding_gap` rather than credited.
//!
//! **What this does NOT establish, first: authentication.** See above. The
//! terminal outcome for an otherwise complete chain is `authentication_gap`,
//! and it is reached only after every other rule has passed. Reaching
//! `present` on this key would need an operator-configured trust root supplied
//! to the analyzer out of band -- an asymmetric verification key selected by
//! the operator, never read from the artifact being judged -- plus a decision
//! about how a complete negative (a creator thread demonstrably outside the
//! attested namespace) is carried. Neither is prepared for by a branch here,
//! deliberately: a half-written admission path is the defect class this
//! project's own review record names.
//!
//! **What this does NOT establish, second: a capability result.** §6 says it
//! directly and it is repeated here because it is the thing a reader will
//! assume: a positive chain is conditional capability evidence. No
//! `ns_capable_noaudit()` result, no security-hook outcome and no
//! accounting-bypass Boolean is observed, derived or reported, in either
//! direction.
//!
//! **What this does NOT establish, third: freshness.** The binding's
//! `challenge` is checked for the producer's own format and for equality
//! across the three documents that carry it. Whether it was fresh is a
//! property of the collection, not of the bytes; `host_reference.py` states
//! that challenge uniqueness across captures is the caller's responsibility,
//! and no retained field can settle it. It is checked because an unchecked
//! declaration is worse, not because it authenticates anything.
//!
//! **What this does NOT establish, fourth: that the collector's procfs view is
//! the host's.** `observation.reference_source`, `collector_topology`,
//! `target_topology` and the six `provenance` fields are the operator-reviewed
//! narrative §6 requires to be retained with the row. They are required to be
//! present and bounded; they are not parsed, scored or believed. PID 1 as seen
//! from the collector's procfs identifies that view and nothing else, which is
//! why the reference namespace is an operator-supplied handle rather than
//! anything this chain discovers.
//!
//! Retained duplication, deliberate and enumerated in `bench/EVIDENCE.md`:
//! the rules below restate `creator_observer.matched_observation`'s transcript
//! grammar, `host_reference._payload`'s and `reference_matches`'s structural
//! and context rules, and `reference_session.authenticate_response`'s
//! namespace equality. Those are the producer's own consumers, run before the
//! inventory was frozen and not published in it, so a verifier that read their
//! conclusions would be reading a self-reported aggregate. This is the sixth
//! instance of that class in this tree and its differences are enumerated
//! there.
//!
//! Borrowed storage, measured against captures produced by the producer's own
//! `StartupObservation` orchestration driven through its public `StartupOS`
//! seam. Both figures are reproduced and asserted by that orchestration in
//! `bench/collect/test_startup_progression.py::CreatorCaptureSize`, and
//! `bench/validation_b6_test.zig` asserts that the window covers them. The capture is bounded
//! by the producer's own startup limits rather than by row scale: `task_ids`
//! refuses an inventory above 1025 parked threads, `_record` bounds the
//! transcript to 65,536 rows and each row to 60,000 bytes, `_startup_text`
//! bounds each retained procfs text to 8,192 bytes, and `expected_setups` is
//! at most 64. A source that exceeds its window is reported with a stated gap
//! and is never judged over a truncated prefix.
const std = @import("std");
const m = @import("validation_manifest.zig");

/// The collector's descriptor. Bounded, so the parser's arena is bounded.
pub const descriptor_limit = 16384;
/// The creator capture, or the replacement startup document that carries one.
/// The contract's fixed profile declares one worker; that capture measures
/// `measured_capture_bytes` through the producer's own orchestration, and a
/// 64-worker capture of the same shape measures `measured_capture_bytes_64`.
pub const capture_limit = 1048576;
/// The signed reference: fixed fields plus the three `observation` narratives
/// and the six `provenance` fields, each bounded to 16,384 bytes by
/// `host_reference._text`.
pub const reference_limit = 262144;
/// `{expected_binding, now_ns}`: one binding, whose text fields carry the same
/// per-field bound.
pub const context_limit = 65536;
/// The unsigned topology observation. Two task brackets, each retaining
/// `status`, `mountinfo` and two `stat` reads. **`observe_host_reference`
/// bounds neither `status` nor `mountinfo`**, so this window is the consumer's
/// bound and not the producer's: a host with a large mount table can exceed it
/// and is then reported, not judged over a prefix.
pub const topology_limit = 262144;

/// Measured, not estimated: a one-worker proxy capture and a 64-worker capture
/// of the same shape, both produced by driving `StartupObservation` through its
/// public OS seam and both reproduced by
/// `bench/collect/test_startup_progression.py::CreatorCaptureSize`, which
/// asserts these exact byte counts against that orchestration's own output
/// serialized the way `capture.durable_json` writes it. The procfs texts in
/// those captures are the seam's, at plausible Linux sizes, rather than a live
/// host's; the window above is sized against the producer's own structural
/// bounds as well as these figures.
pub const measured_capture_bytes = 15667;
pub const measured_capture_bytes_64 = 592923;

pub const schema = "zl4-b6-attestation";
pub const capture_schema = "zl4-owned-creator-ptrace";
pub const reference_schema = "zl4-host-initial-user-namespace-reference";
pub const reference_version = 2;
pub const topology_kind = "unsigned-host-topology-observation";

/// `SIGTRAP | 0x80`: the syscall-stop signal `PTRACE_O_TRACESYSGOOD` delivers.
const syscall_trap = 133;
/// `__NR_io_uring_setup` on x86-64, the only syscall this observation brackets.
const setup_syscall = 425;

pub const source_bound_gap: m.AdmissionGap = .{ .text = "a source the descriptor names exceeds the bounded window this verifier reads it through", .class = .analyzer_limit };
pub const subject_unarmed_gap: m.AdmissionGap = .{ .text = "the judged B6 subject is not an actor the arming record attributes, so no armed identity or observed binary exists to scope the creator thread to; a replacement incarnation's concrete binding is appended to the incarnation ledger, which this verifier does not read", .class = .unestablished };
pub const binary_binding_gap: m.AdmissionGap = .{ .text = "no retained actor-to-observed-binary binding for the judged B6 subject (arming.actors.executable absent, unresolved or contradicted)", .class = .unestablished };
pub const subject_scope_gap: m.AdmissionGap = .{ .text = "the observed creator thread is not a thread the arming record attributes to the judged subject actor on this host's boot, so it establishes nothing for this actor", .class = .unestablished };
pub const attestation_binding_gap: m.AdmissionGap = .{ .text = "the retained reference's authenticated binding names a task incarnation that is not the creator thread this capture observed, so it attests some other thread and not this one", .class = .unestablished };
pub const handle_correlation_gap: m.AdmissionGap = .{ .text = "the collector's two live reads of the creator thread's user-namespace handle disagree, so leg 2 of the chain is not correlated to leg 1", .class = .unestablished };
pub const namespace_unmatched_gap: m.AdmissionGap = .{ .text = "the creator thread's retained user-namespace handle is not the namespace the retained reference names, so the chain correlates no initial-user-namespace membership for the creator thread", .class = .unestablished };
pub const authentication_gap: m.AdmissionGap = .{ .text = "the retained reference is authenticated only by an operator-provisioned key that is deliberately never retained with the row, so this analyzer has no trust path to it and §6's independently authenticated host reference is unestablished offline", .class = .unestablished };

/// One subject's chain, as the collector paired it. It asserts nothing: the
/// four files it names carry the producer's own observations.
pub const Entry = struct {
    subject_actor_id: []const u8,
    /// `creator-observation.json`, or the `replacement-startup.json` that
    /// carries one.
    creator_capture: m.ArtifactRef,
    /// The operator-signed initial-user-namespace reference.
    reference: m.ArtifactRef,
    /// `{expected_binding, now_ns}`, retained independently of the response.
    collection_context: m.ArtifactRef,
    /// The unsigned topology observation the reference's provenance hashes.
    topology: m.ArtifactRef,
};

pub const Bundle = struct {
    schema: []const u8,
    schema_version: u32,
    attempt: m.AttemptId,
    subjects: []const Entry,
};

/// Reading one bounded source. `Unbounded` is a stated gap, not a defect in
/// the artifact: the producer wrote more than this verifier reads, and a
/// judgment over the prefix would be a judgment over an obligation nobody
/// stated. It carries its own variant rather than sharing `Malformed` so that
/// a later change cannot report one as the other.
const BoundedError = error{ Malformed, Unbounded };

// ---------------------------------------------------------------------------
// the producer's documents
// ---------------------------------------------------------------------------

const Namespace = struct {
    device: u64,
    inode: u64,

    fn eql(a: Namespace, b: Namespace) bool {
        return a.device == b.device and a.inode == b.inode;
    }
};

/// A namespace handle the collector still held open when it stat'd it.
/// `retained_handle` is the producer's own record that the FD outlived the
/// read; a value other than `true` is a read this verifier will not use.
const Handle = struct {
    device: u64,
    inode: u64,
    retained_handle: bool,

    fn namespace(self: Handle) Namespace {
        return .{ .device = self.device, .inode = self.inode };
    }
};

/// The five-field task incarnation every producer in this tree validates.
const Identity = struct {
    boot_id: []const u8,
    procfs_ns: Namespace,
    tgid: u32,
    tid: u32,
    start_ticks: u64,

    fn eql(a: Identity, b: Identity) bool {
        return std.mem.eql(u8, a.boot_id, b.boot_id) and a.procfs_ns.eql(b.procfs_ns) and
            a.tgid == b.tgid and a.tid == b.tid and a.start_ticks == b.start_ticks;
    }
};

/// `creator_observer._observe`'s result, parsed with the exact key set
/// `matched_observation` requires. It is re-parsed strictly out of the
/// surrounding document for exactly that reason.
const Observation = struct {
    identity: Identity,
    before_ns: u64,
    after_ns: u64,
    user_ns: Handle,
    status: []const u8,
    stat_before: []const u8,
    stat_after: []const u8,
};

/// One retained intervention row. `kind`, `tid`, `sequence` and
/// `monotonic_ns` are written for every row; the rest are per-kind and absent
/// elsewhere. `observation` stays a `Value` so it can be re-parsed under the
/// exact-key-set rule the surrounding parse cannot express.
const Row = struct {
    sequence: u32,
    kind: []const u8,
    tid: u32,
    monotonic_ns: u64,
    signal: ?u32 = null,
    event: ?u32 = null,
    syscall: ?u32 = null,
    result_raw: ?i64 = null,
    observation: ?std.json.Value = null,
};

/// One setup attempt: its four transcript rows, by sequence number, and the
/// identity the namespace read resolved.
const Attempt = struct {
    sequence: u32,
    entry: u32,
    read: u32,
    @"resume": u32,
    exit: u32,
    identity: Identity,
};

/// The owned-startup capture. `ignore_unknown_fields` is on because the
/// document carries per-phase diagnostics -- the parked-thread inventory, its
/// bracketed procfs enumeration and the whole gate record, including the
/// proxy's own worker exports -- that are no part of this judgment and that
/// differ by which phase the startup reached. Every field judged here is named
/// and required.
const Capture = struct {
    schema: []const u8,
    version: u32,
    complete: bool,
    owned_pid: u32,
    attempts: []const Attempt,
    interventions: []const Row,
    @"error": ?[]const u8,
};

/// The replacement's startup document. Its `creator_observation` member is the
/// same capture; the startup proof and authority observation beside it belong
/// to the incarnation binding, which this verifier does not judge.
const StartupDocument = struct {
    creator_observation: Capture,
};

/// Which of the two documents the bytes are is read off the producer's own
/// schema tag, never off the descriptor: a descriptor that could choose the
/// shape could choose which document a rule is applied to.
const Discriminator = struct {
    schema: ?[]const u8 = null,
};

const CollectorTask = struct {
    identity: Identity,
    user_ns: Namespace,
    pid_ns: Namespace,
    mount_ns: Namespace,
};

/// `host_reference.validate_binding`'s exact field set.
const Binding = struct {
    boot_id: []const u8,
    run_id: []const u8,
    attempt_id: []const u8,
    challenge: []const u8,
    collector: CollectorTask,
    subject: Identity,
};

const Validity = struct { begin_ns: u64, end_ns: u64 };

/// The retained narrative §6 requires. Bounded and required; never parsed.
const ReferenceObservation = struct {
    begin_ns: u64,
    end_ns: u64,
    reference_source: []const u8,
    collector_topology: []const u8,
    target_topology: []const u8,
};

const Provenance = struct {
    operator_id: []const u8,
    host_id: []const u8,
    topology_source: []const u8,
    topology_sha256: []const u8,
    initial_namespace_basis: []const u8,
    wrapper_audit: []const u8,
};

const Reference = struct {
    device_major_minor: []const u64,
    inode: u64,
    binding: Binding,
    validity: Validity,
    observation: ReferenceObservation,
    provenance: Provenance,
};

/// The signed artifact. Parsed closed: `host_reference._keys` rejects any
/// other field, so an unknown one is a producer this verifier has not been
/// taught to read rather than a diagnostic to skip.
const ReferenceArtifact = struct {
    schema: []const u8,
    version: u32,
    reference: Reference,
    signature: []const u8,
};

/// `reference_session.authenticate_response`'s retained collection context.
const CollectionContext = struct {
    expected_binding: Binding,
    now_ns: u64,
};

const TopologyTask = struct {
    tgid: u32,
    tid: u32,
    start_ticks: u64,
    namespaces: struct { user: Namespace, pid: Namespace, mnt: Namespace },
    stat_before: []const u8,
    stat_after: []const u8,
    status: []const u8,
    mountinfo: []const u8,
};

/// `host_reference.observe_host_reference`'s unsigned result.
const Topology = struct {
    kind: []const u8,
    version: u32,
    boot_id: []const u8,
    proc_root: []const u8,
    procfs_ns: Namespace,
    begin_ns: u64,
    end_ns: u64,
    reference_namespace: Namespace,
    collector: TopologyTask,
    target: TopologyTask,
};

// ---------------------------------------------------------------------------
// the producer's rules, restated
// ---------------------------------------------------------------------------

/// The Linux `dev_t` decomposition `creator.native_device` performs, restated
/// because the signed reference states a major/minor pair while every handle
/// the collector held is a raw `st_dev`.
fn nativeDevice(device: u64) [2]u64 {
    return .{
        ((device >> 8) & 0xfff) | ((device >> 32) & 0xfffff000),
        (device & 0xff) | ((device >> 12) & 0xffffff00),
    };
}

fn isLowerHex(text: []const u8, len: usize) bool {
    if (text.len != len) return false;
    for (text) |c| if (!(c >= '0' and c <= '9') and !(c >= 'a' and c <= 'f')) return false;
    return true;
}

/// `host_reference._text`: a nonempty, bounded evidence narrative. The
/// producer also rejects all-whitespace; that is restated here because a
/// blank narrative is the absence §6 asks to be retained, wearing a value.
fn isBoundedText(text: []const u8) bool {
    if (text.len == 0 or text.len > 16384) return false;
    for (text) |c| if (!std.ascii.isWhitespace(c)) return true;
    return false;
}

/// The challenge format `validate_binding` requires: 32..128 lower-case hex.
fn isChallenge(text: []const u8) bool {
    if (text.len < 32 or text.len > 128) return false;
    for (text) |c| if (!(c >= '0' and c <= '9') and !(c >= 'a' and c <= 'f')) return false;
    return true;
}

fn namespaceValid(ns: Namespace) bool {
    return ns.inode >= 1;
}

/// `host_reference._identity`.
fn identityValid(id: Identity) bool {
    return isBoundedText(id.boot_id) and namespaceValid(id.procfs_ns) and
        id.tgid >= 1 and id.tid >= 1 and id.start_ticks >= 1;
}

fn bindingEql(a: Binding, b: Binding) bool {
    return std.mem.eql(u8, a.boot_id, b.boot_id) and std.mem.eql(u8, a.run_id, b.run_id) and
        std.mem.eql(u8, a.attempt_id, b.attempt_id) and std.mem.eql(u8, a.challenge, b.challenge) and
        a.subject.eql(b.subject) and a.collector.identity.eql(b.collector.identity) and
        a.collector.user_ns.eql(b.collector.user_ns) and a.collector.pid_ns.eql(b.collector.pid_ns) and
        a.collector.mount_ns.eql(b.collector.mount_ns);
}

/// `host_reference.validate_binding`, restated.
fn checkBinding(binding: Binding) bool {
    for ([_][]const u8{ binding.boot_id, binding.run_id, binding.attempt_id }) |text|
        if (!isBoundedText(text)) return false;
    if (!isChallenge(binding.challenge)) return false;
    if (!identityValid(binding.subject) or !identityValid(binding.collector.identity)) return false;
    for ([_]Namespace{ binding.collector.user_ns, binding.collector.pid_ns, binding.collector.mount_ns }) |ns|
        if (!namespaceValid(ns)) return false;
    // The collector and the subject must be the same boot and the same procfs
    // view, or they are not two observations of one host.
    if (!std.mem.eql(u8, binding.boot_id, binding.subject.boot_id)) return false;
    if (!std.mem.eql(u8, binding.boot_id, binding.collector.identity.boot_id)) return false;
    return binding.subject.procfs_ns.eql(binding.collector.identity.procfs_ns);
}

/// `host_reference._payload` plus `reference_matches`'s time rule, restated
/// over the signed artifact and the independently retained collection context.
fn checkReference(artifact: ReferenceArtifact, ctx: CollectionContext) bool {
    if (!std.mem.eql(u8, artifact.schema, reference_schema)) return false;
    if (artifact.version != reference_version) return false;
    // The signature is not verified here and cannot be; it is required to be
    // the producer's own shape so that an artifact carrying no signature at
    // all is rejected as the producer's document rather than refused later as
    // an unauthenticated one.
    if (!isLowerHex(artifact.signature, 64)) return false;
    const reference = artifact.reference;
    if (reference.device_major_minor.len != 2) return false;
    if (reference.inode < 1) return false;
    if (!checkBinding(reference.binding)) return false;
    const validity = reference.validity;
    // Bounded to at most 120 seconds, and non-empty. The emptiness test is
    // load-bearing for the subtraction below and is a second barrier for the
    // window itself: no observation can satisfy the ordering rule after it
    // inside an empty or inverted window, so no fixture reaches it through
    // that rule alone.
    if (validity.end_ns <= validity.begin_ns) return false;
    if (validity.end_ns - validity.begin_ns > 120_000_000_000) return false;
    const observation = reference.observation;
    if (!(validity.begin_ns <= observation.begin_ns and observation.begin_ns <= observation.end_ns and
        observation.end_ns < validity.end_ns)) return false;
    for ([_][]const u8{ observation.reference_source, observation.collector_topology, observation.target_topology }) |text|
        if (!isBoundedText(text)) return false;
    const provenance = reference.provenance;
    for ([_][]const u8{
        provenance.operator_id,          provenance.host_id,
        provenance.topology_source,      provenance.topology_sha256,
        provenance.initial_namespace_basis, provenance.wrapper_audit,
    }) |text| if (!isBoundedText(text)) return false;
    if (!isLowerHex(provenance.topology_sha256, 64)) return false;
    // `reference_matches`: the binding is the one the collector generated, and
    // the collection time is after the observation and inside the window. The
    // context's own binding needs no separate structural pass: equality with
    // the checked one is stronger than repeating the checks over it.
    if (!bindingEql(reference.binding, ctx.expected_binding)) return false;
    return observation.end_ns <= ctx.now_ns and ctx.now_ns < validity.end_ns;
}

/// `host_reference.observe_host_reference`'s own consistency, plus
/// `reference_session.prepare`'s derivation of the binding from it.
fn checkTopology(topology: Topology, reference: Reference, binding: Binding) bool {
    if (!std.mem.eql(u8, topology.kind, topology_kind) or topology.version != 1) return false;
    if (!isBoundedText(topology.boot_id) or !isBoundedText(topology.proc_root)) return false;
    if (!namespaceValid(topology.procfs_ns) or !namespaceValid(topology.reference_namespace)) return false;
    if (topology.begin_ns > topology.end_ns) return false;
    // `prepare` builds both identities out of this one observation, so the
    // binding cannot name a boot or a procfs view the topology did not see.
    if (!std.mem.eql(u8, topology.boot_id, binding.boot_id)) return false;
    if (!topology.procfs_ns.eql(binding.subject.procfs_ns)) return false;
    const tasks = [_]struct { task: TopologyTask, identity: Identity }{
        .{ .task = topology.collector, .identity = binding.collector.identity },
        .{ .task = topology.target, .identity = binding.subject },
    };
    for (tasks) |pair| {
        if (pair.task.tgid != pair.identity.tgid or pair.task.tid != pair.identity.tid) return false;
        if (pair.task.start_ticks != pair.identity.start_ticks) return false;
        for ([_]Namespace{ pair.task.namespaces.user, pair.task.namespaces.pid, pair.task.namespaces.mnt }) |ns|
            if (!namespaceValid(ns)) return false;
        for ([_][]const u8{ pair.task.stat_before, pair.task.stat_after, pair.task.status }) |text|
            if (text.len == 0) return false;
    }
    // The collector's own three namespaces are the ones the binding carries.
    if (!topology.collector.namespaces.user.eql(binding.collector.user_ns)) return false;
    if (!topology.collector.namespaces.pid.eql(binding.collector.pid_ns)) return false;
    if (!topology.collector.namespaces.mnt.eql(binding.collector.mount_ns)) return false;
    // `authenticate_response`: the signed reference must name the namespace
    // handle the collector actually held, decomposed the way Linux does.
    const decomposed = nativeDevice(topology.reference_namespace.device);
    if (decomposed[0] != reference.device_major_minor[0] or decomposed[1] != reference.device_major_minor[1]) return false;
    return topology.reference_namespace.inode == reference.inode;
}

/// The creator thread and the window its setups occupied.
const Creator = struct {
    identity: Identity,
    /// The user-namespace handle the collector read while the thread was
    /// stopped inside its own setup syscall.
    user_ns: Handle,
    begin_ns: u64,
    end_ns: u64,
};

const CaptureError = error{Malformed};

/// `creator_observer.matched_observation`'s transcript grammar, restated over
/// the retained capture.
///
/// What is restated: the capture's own completion flags, the dense
/// non-decreasing transcript, the per-attempt four-row bracket and its row
/// kinds, owners and ordering, the single intervening syscall-exit stop, the
/// namespace read's exact field set and its bracketing, the identity equality
/// between the attempt and the read, and the per-thread attempt numbering.
///
/// What is not: `matched_observation` also re-derives the attempt's syscall
/// result against a caller-supplied native pair, which is `creator.py`'s join
/// against a separate perf capture and is no part of this chain. §6's leg 1 is
/// the snapshot and its TID, not the ring the setup returned.
fn readCreator(allocator: std.mem.Allocator, capture: Capture) CaptureError!Creator {
    if (!std.mem.eql(u8, capture.schema, capture_schema) or capture.version != 1) return error.Malformed;
    if (!capture.complete or capture.@"error" != null) return error.Malformed;
    if (capture.owned_pid == 0) return error.Malformed;
    const rows = capture.interventions;
    if (rows.len == 0) return error.Malformed;
    if (!std.mem.eql(u8, rows[rows.len - 1].kind, "detach-complete")) return error.Malformed;
    for (rows, 0..) |row, i| {
        if (row.sequence != i + 1) return error.Malformed;
        if (i != 0 and row.monotonic_ns < rows[i - 1].monotonic_ns) return error.Malformed;
    }
    if (capture.attempts.len == 0 or capture.attempts.len > 64) return error.Malformed;

    // Every transcript row an attempt claims is claimed by exactly one
    // attempt: `matched_observation` tracks that with a used set.
    const used = allocator.alloc(bool, rows.len) catch return error.Malformed;
    @memset(used, false);

    var creator: ?Creator = null;
    for (capture.attempts) |attempt| {
        const indices = [_]u32{ attempt.entry, attempt.read, attempt.@"resume", attempt.exit };
        for (indices, 0..) |index, i| {
            if (index < 1 or index > rows.len) return error.Malformed;
            if (used[index - 1]) return error.Malformed;
            if (i != 0 and index <= indices[i - 1]) return error.Malformed;
            used[index - 1] = true;
        }
        const entry = rows[attempt.entry - 1];
        const read = rows[attempt.read - 1];
        const resumed = rows[attempt.@"resume" - 1];
        const exited = rows[attempt.exit - 1];
        const bracket = [_]Row{ entry, read, resumed, exited };
        const kinds = [_][]const u8{ "setup-entry-stop", "namespace-read", "syscall-resume", "setup-exit-stop" };
        for (bracket, kinds) |row, kind| {
            if (!std.mem.eql(u8, row.kind, kind)) return error.Malformed;
            if (row.tid != attempt.identity.tid) return error.Malformed;
        }
        if ((entry.syscall orelse return error.Malformed) != setup_syscall) return error.Malformed;
        if ((resumed.signal orelse return error.Malformed) != 0) return error.Malformed;
        if (exited.result_raw == null) return error.Malformed;
        // Between the resume and the exit the only intervention for this
        // thread is the kernel's syscall-exit stop for this same syscall.
        var middle: usize = 0;
        for (rows[@as(usize, attempt.@"resume") .. @as(usize, attempt.exit) - 1]) |row| {
            if (row.tid != attempt.identity.tid) continue;
            middle += 1;
            if (middle > 1 or !std.mem.eql(u8, row.kind, "stop")) return error.Malformed;
            if ((row.signal orelse return error.Malformed) != syscall_trap) return error.Malformed;
            if ((row.event orelse return error.Malformed) != 0) return error.Malformed;
        }
        if (middle != 1) return error.Malformed;
        // The namespace read, under the exact key set the producer writes.
        const value = read.observation orelse return error.Malformed;
        const observation = std.json.parseFromValueLeaky(Observation, allocator, value, .{}) catch return error.Malformed;
        if (!observation.identity.eql(attempt.identity)) return error.Malformed;
        if (!identityValid(observation.identity)) return error.Malformed;
        if (observation.identity.tgid != capture.owned_pid) return error.Malformed;
        if (!observation.user_ns.retained_handle) return error.Malformed;
        if (!namespaceValid(observation.user_ns.namespace())) return error.Malformed;
        for ([_][]const u8{ observation.status, observation.stat_before, observation.stat_after }) |text|
            if (text.len == 0 or text.len > 8192) return error.Malformed;
        // Leg 2's liveness: the handle was read inside the thread's own stop,
        // between the entry to its setup syscall and the resume from it.
        if (!(entry.monotonic_ns <= observation.before_ns and observation.before_ns <= observation.after_ns and
            observation.after_ns <= read.monotonic_ns and read.monotonic_ns <= resumed.monotonic_ns)) return error.Malformed;
        // One creator thread. §6's subject is that thread; a capture with two
        // of them names no single subject and the runner refuses to request an
        // attestation for one.
        if (creator) |seen| {
            if (!seen.identity.eql(attempt.identity)) return error.Malformed;
            if (!seen.user_ns.namespace().eql(observation.user_ns.namespace())) return error.Malformed;
            creator = .{
                .identity = seen.identity,
                .user_ns = seen.user_ns,
                .begin_ns = @min(seen.begin_ns, entry.monotonic_ns),
                .end_ns = @max(seen.end_ns, exited.monotonic_ns),
            };
        } else creator = .{
            .identity = attempt.identity,
            .user_ns = observation.user_ns,
            .begin_ns = entry.monotonic_ns,
            .end_ns = exited.monotonic_ns,
        };
    }
    // The creator thread's attempts are numbered from one, in the transcript's
    // own order. The producer numbers per thread; one creator thread is
    // required above, so per-thread and whole-capture numbering coincide here
    // and the stricter reading is not a rule this verifier invented.
    var expected: u32 = 0;
    for (capture.attempts) |attempt| {
        expected += 1;
        if (attempt.sequence != expected) return error.Malformed;
    }
    return creator orelse error.Malformed;
}

// ---------------------------------------------------------------------------
// provenance
// ---------------------------------------------------------------------------

/// The arming record's entry for `actor_id`, or null when it is absent or
/// declared more than once.
fn actor(arming: m.Arming, actor_id: []const u8) ?m.Actor {
    var found: ?m.Actor = null;
    for (arming.actors) |a| if (std.mem.eql(u8, a.actor_id, actor_id)) {
        if (found != null) return null;
        found = a;
    };
    return found;
}

/// A source named by the descriptor: retained without claiming any key. Only
/// the descriptor claims a key.
fn sourceRole(ref: m.ArtifactRef, producer: []const u8) bool {
    return ref.clock_domain == .monotonic and ref.role == .evidence and
        ref.evidence_keys.len == 0 and ref.subject_actor_ids.len == 1 and
        std.mem.eql(u8, ref.subject_actor_ids[0], "collector") and
        std.mem.eql(u8, ref.producer_actor_id, producer);
}

fn readBounded(source: m.ArtifactInput, buffer: []u8) BoundedError![]const u8 {
    var reader = source.open() catch return error.Malformed;
    // The close is a check, not only a release, and `artifact_reader.bounded`
    // is what performs it: it calls `try reader.close()` on both of its
    // success paths, so a source that changed under this verifier surfaces as
    // an error from the call below rather than being swallowed. The defer is
    // therefore not the close check -- `Reader.close` is idempotent, so on a
    // success path it does nothing at all. It exists only to release a reader
    // that `bounded` left open, which is the `FileTooLarge` path.
    defer reader.close() catch {};
    return m.artifact_reader.bounded(&reader, buffer) catch |err| switch (err) {
        error.FileTooLarge => error.Unbounded,
        else => error.Malformed,
    };
}

// ---------------------------------------------------------------------------
// admission
// ---------------------------------------------------------------------------

/// §6: the creator thread's initial-user-namespace attestation chain.
pub fn verify(input: m.VerifyInput) m.VerifyOutcome {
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

    // The descriptor is the collector's; a producer under test does not write
    // the file that pairs its own evidence.
    const collector = actor(context.arming, input.artifact.ref.producer_actor_id) orelse return .{ .state = .mismatched };
    if (!std.mem.eql(u8, collector.role, "collector")) return .{ .state = .mismatched };

    // Exactly one entry claims the judged subject, and no subject is claimed
    // twice: a descriptor with two chains for one actor offers a choice, and
    // choosing is what a verifier may not do.
    var entry: ?Entry = null;
    if (bundle.subjects.len == 0) return .{ .state = .malformed };
    for (bundle.subjects, 0..) |candidate, i| {
        for (bundle.subjects[0..i]) |prior|
            if (std.mem.eql(u8, prior.subject_actor_id, candidate.subject_actor_id)) return .{ .state = .malformed };
        if (std.mem.eql(u8, candidate.subject_actor_id, input.subject_actor_id)) entry = candidate;
    }
    const chain = entry orelse return .{ .state = .mismatched };

    const refs = [_]m.ArtifactRef{ chain.creator_capture, chain.reference, chain.collection_context, chain.topology };
    for (refs, 0..) |ref, i| {
        if (!sourceRole(ref, collector.actor_id)) return .{ .state = .mismatched };
        // A second barrier with no natural input: a descriptor that named
        // itself would have to be keyless and collector-subject to get past
        // the role test above, and a descriptor is neither. It stays as
        // defence in depth against a future change to either rule.
        if (std.mem.eql(u8, ref.path, input.artifact.ref.path)) return .{ .state = .mismatched };
        for (refs[0..i]) |prior| if (std.mem.eql(u8, prior.path, ref.path)) return .{ .state = .mismatched };
    }
    // Every chain in the descriptor is a distinct set of files: the same
    // reference pointed at two subjects is the substitution §6's binding rule
    // exists to refuse, and it is refused here before either is read.
    for (bundle.subjects) |other| {
        if (std.mem.eql(u8, other.subject_actor_id, chain.subject_actor_id)) continue;
        const theirs = [_]m.ArtifactRef{ other.creator_capture, other.reference, other.collection_context, other.topology };
        for (theirs) |mine| for (refs) |ours| if (std.mem.eql(u8, mine.path, ours.path)) return .{ .state = .malformed };
    }

    var inputs: [refs.len]m.ArtifactInput = undefined;
    for (refs, &inputs) |ref, *resolved|
        resolved.* = context.resolve(ref) catch return .{ .state = .mismatched };

    const buffers = [_][]u8{
        a.alloc(u8, capture_limit) catch return .{ .state = .malformed },
        a.alloc(u8, reference_limit) catch return .{ .state = .malformed },
        a.alloc(u8, context_limit) catch return .{ .state = .malformed },
        a.alloc(u8, topology_limit) catch return .{ .state = .malformed },
    };
    var bytes: [refs.len][]const u8 = undefined;
    for (inputs, buffers, &bytes) |source, buffer, *slot| {
        slot.* = readBounded(source, buffer) catch |err| switch (err) {
            error.Unbounded => return .{ .state = .unverifiable, .admission_gap = source_bound_gap },
            error.Malformed => return .{ .state = .malformed },
        };
    }

    // Which document the capture bytes are is the producer's own schema tag.
    const discriminator = std.json.parseFromSliceLeaky(Discriminator, a, bytes[0], .{ .ignore_unknown_fields = true }) catch return .{ .state = .malformed };
    const capture = blk: {
        if (discriminator.schema) |tag| if (std.mem.eql(u8, tag, capture_schema))
            break :blk std.json.parseFromSliceLeaky(Capture, a, bytes[0], .{ .ignore_unknown_fields = true }) catch return .{ .state = .malformed };
        const document = std.json.parseFromSliceLeaky(StartupDocument, a, bytes[0], .{ .ignore_unknown_fields = true }) catch return .{ .state = .malformed };
        break :blk document.creator_observation;
    };
    const creator = readCreator(a, capture) catch return .{ .state = .malformed };

    const signed = std.json.parseFromSliceLeaky(ReferenceArtifact, a, bytes[1], .{}) catch return .{ .state = .malformed };
    const collection = std.json.parseFromSliceLeaky(CollectionContext, a, bytes[2], .{}) catch return .{ .state = .malformed };
    const topology = std.json.parseFromSliceLeaky(Topology, a, bytes[3], .{}) catch return .{ .state = .malformed };
    if (!checkReference(signed, collection)) return .{ .state = .malformed };
    const binding = signed.reference.binding;
    // The producer's own hash chain: the reference's provenance names the
    // topology artifact by the digest the attempt froze at `collected`.
    if (!std.mem.eql(u8, signed.reference.provenance.topology_sha256, chain.topology.sha256.slice())) return .{ .state = .malformed };
    if (!checkTopology(topology, signed.reference, binding)) return .{ .state = .malformed };

    // This attempt's reference, not some other attempt's. `prepare` is called
    // with the attempt's own run identity and rendered identity, so unlike
    // A2's `--attempt-id` this is a rule the producer already states.
    var attempt_buffer: [128]u8 = undefined;
    const rendered = context.manifest.attempt.render(&attempt_buffer) catch return .{ .state = .malformed };
    if (!std.mem.eql(u8, binding.run_id, context.manifest.attempt.run_id.slice())) return .{ .state = .mismatched };
    if (!std.mem.eql(u8, binding.attempt_id, rendered)) return .{ .state = .mismatched };

    // Leg 3 is bound to leg 1: the attested incarnation is the creator thread
    // this capture observed, in all five fields. A reference acquired for one
    // incarnation cannot attest another, which is what stops an original
    // proxy's reference being copied onto a replacement.
    if (!binding.subject.eql(creator.identity)) return .{ .state = .unverifiable, .admission_gap = attestation_binding_gap };
    // Leg 2 read twice, independently: the ptrace-stopped read inside the
    // setup syscall, and the collector's own topology bracket.
    if (!topology.target.namespaces.user.eql(creator.user_ns.namespace()))
        return .{ .state = .unverifiable, .admission_gap = handle_correlation_gap };
    // The setup the attestation is about happened inside the window the
    // operator attested over.
    if (!(signed.reference.validity.begin_ns <= creator.begin_ns and creator.begin_ns <= creator.end_ns and
        creator.end_ns < signed.reference.validity.end_ns)) return .{ .state = .unverifiable, .admission_gap = attestation_binding_gap };

    // Whose creator thread this is, before anything is said about it. The
    // subject must be an armed actor: the arming record is the only
    // independent statement of which PID and TIDs the row's actors had, and
    // §2 does not rewrite it after the fact.
    const subject = actor(context.arming, input.subject_actor_id) orelse
        return .{ .state = .unverifiable, .admission_gap = subject_unarmed_gap };
    // What actually executed. Nothing in this chain carries an executable
    // hash, so the binding is a precondition rather than a comparison: an
    // actor whose observed image does not resolve is an actor whose creator
    // thread ran something the arming record cannot name, and §6's subject is
    // that thread. The gate is re-established here rather than inherited.
    if (m.resolveExecutable(context.arming, subject) == null)
        return .{ .state = .unverifiable, .admission_gap = binary_binding_gap };
    if (!std.mem.eql(u8, creator.identity.boot_id, context.arming.host.boot_id))
        return .{ .state = .unverifiable, .admission_gap = subject_scope_gap };
    const pid = subject.pid orelse return .{ .state = .unverifiable, .admission_gap = subject_scope_gap };
    if (capture.owned_pid != pid or creator.identity.tgid != pid)
        return .{ .state = .unverifiable, .admission_gap = subject_scope_gap };
    var owned = false;
    for (subject.tids) |tid| owned = owned or tid == creator.identity.tid;
    if (!owned) return .{ .state = .unverifiable, .admission_gap = subject_scope_gap };

    // The correlation §6's three legs exist to make. It is reported as its own
    // condition because a chain that does not even correlate is a different
    // state from one that does; neither is admission, because the reference
    // the handle is compared against is not authenticated to this analyzer.
    const handle = nativeDevice(creator.user_ns.device);
    if (handle[0] != signed.reference.device_major_minor[0] or handle[1] != signed.reference.device_major_minor[1] or
        creator.user_ns.inode != signed.reference.inode)
        return .{ .state = .unverifiable, .admission_gap = namespace_unmatched_gap };

    // Reached only by a correlated, subject-scoped, self-consistent chain: the
    // reference it rests on is authenticated by a key this analyzer does not
    // and must not hold, so §6's leg 3 is unestablished here and no membership
    // is claimed in either direction.
    return .{ .state = .unverifiable, .admission_gap = authentication_gap };
}

test {
    _ = @import("validation_b6_test.zig");
}
