# Process/memlock provenance for issue #77, Task 3

Status: **draft for review; factual basis for a separately agreed instrumentation
seam, not implementation or execution authorization**.

Research date: 2026-09-08. Scope: factual measurement constraints, upstream Linux
v6.12/v6.17 and Linux man-pages. Builds on
[the kernel-contract notes](2026-09-05-zero-copy-kernel-contracts.md).
This research performed no implementation, tests, tracing, workloads or dispatch,
and selected no product/interface choices. No deployment state was measured.

**Evidence vocabulary:** “observed” below means a successful userspace read or
syscall result that a measurement could record, not a measurement made in this
research. “Inferred” means a conclusion conditional on source matching, identity,
and timing. “Unknown” means insufficient evidence; it is not false, zero,
unlimited, initial-namespace membership, or permission granted.

## 1. What the ring actually captures

Both tags' `io_uring_create()` contain:

```c
if (!ns_capable_noaudit(&init_user_ns, CAP_IPC_LOCK))
        ctx->user = get_uid(current_user());
```

`ns_capable_common()` checks `security_capable(current_cred(), ns, cap, opts)`.
Thus the relevant subject is the **thread executing ring creation**, against the
**initial user namespace**. `security_capable()` invokes the capable security
hooks; a raw effective-capability bit is not the whole security decision.
[C12][C17][K12][K17][L12][L17]

In both tags, notification accounting later tests `ctx->user`, not a fresh
`CAP_IPC_LOCK` check. Accordingly, dropping that capability after a successfully
created bypassing ring does not turn on this accounting; gaining it after an
accounted ring was created does not turn accounting off. This is a source-derived
inference about this ring state, not an assertion that all allocations or memory
limits are bypassed. An inherited/passed ring requires its creator's provenance,
not merely the recipient's current status. Successful setup alone cannot reveal
which accounting branch was selected. [C12][C17][N12][N17]

The limit is different: `__io_account_mem()` reads
`rlimit(RLIMIT_MEMLOCK) >> PAGE_SHIFT` when charging. `rlimit()` reads the current
execution task's shared process soft limit. The ring captures the charged user
reference/accounting mode, **not an immutable memlock limit**. A startup or
creation-time limit is not proof of the limit during a later charge, especially
where execution context differs. [R12][R17][Q12][Q17]

## 2. Capability evidence and its limits

`CapEff` is a hexadecimal effective-capability mask; Linux capabilities are
per-thread. `CAP_IPC_LOCK` is bit 14 (mask `0x4000`). Neither UID 0, a nonempty
permitted/bounding set, nor this effective bit alone establishes authority in the
initial user namespace. [STATUS][CAPS][CAPDEF]

The common-capability code in both tags returns the effective-bit result when
credential and target user namespaces match. It rejects an initial-namespace
target when the credential namespace is a descendant; namespace ownership does
not grant capabilities upward. v6.17 factors this logic into
`cap_capable_helper()` and adds a trace call, without changing that rule.
[B12][B17][USERNS]

Evidence implications, conditional on the snapshot matching creation:

- **Observed:** successfully parsed creator-thread effective mask; authenticated
  identity of that thread's user namespace; individual read times/results.
- **Inferred:** proven initial-namespace membership plus bit 14 set satisfies the
  common-capability portion of the check. Additional security-hook denial and
  changes between reads and setup remain possible. Do not relabel this as an
  observed full `ns_capable_noaudit()` success or observed ring bypass.
- **Inferred negative:** bit 14 absent, or proven descendant user-namespace
  membership, cannot satisfy this common-capability check at that instant.
- **Unknown:** raw bit set with unresolved namespace provenance; missing mask;
  unrelated thread's credentials; creation predating the observation; unverified
  vendor behavior. None supports a bypass Boolean.

No direct, side-effect-free userspace query for the exact historical ring-creation
security-hook outcome was established by these sources. A different privileged
operation would test its own conditions, not prove this ring's branch. These
notes do not authorize such a probe. [C12][C17][K12][K17][L12][L17]

## 3. Namespace identity: positive evidence, not failure heuristics

| Evidence | What it establishes | What it does not establish |
| --- | --- | --- |
| Genuine namespace handle and `fstat` device/inode (or namespace symlink text) | Identity evidence. Matching device and inode identifies the same namespace; keeping the handle open keeps it alive. | An arbitrary inode value alone does not label a namespace initial. A textual record requires trustworthy procfs/path provenance. [NS] |
| Match against an independently established initial-user-namespace handle | Same namespace as that reference, conditional on authentic handles/reference provenance. | The name “host” or path `/proc/1/ns/user` does not authenticate the reference. [NS][PIDNS] |
| Match with `/proc/1/ns/user` | Same user namespace as PID 1 visible through that procfs mount. | Procfs visibility is tied to the mounting process's PID namespace; that PID 1 can be a container init. Matching it does not prove initial **user** namespace membership. Conversely a container PID namespace can still use the initial user namespace. [PIDNS][USERNS] |
| Successful `NS_GET_PARENT` on a user-namespace handle | The queried namespace has a parent, so it is not initial; the returned FD identifies that parent. | It does not identify the caller's namespace unless the queried handle is independently tied to it. [PARENT] |
| `NS_GET_PARENT` fails with `EPERM` | Only the failed operation and errno. | Both out-of-scope parents and the initial namespace yield `EPERM`; permission failure must never prove initial membership. `ENOTTY`/`EINVAL` and inaccessible procfs likewise do not prove it. [PARENT][U12][U17] |

The subtle self-query case is especially important: both tags' `ns_get_owner()`
walk from the queried user namespace's parent upward, requiring that chain to
reach the caller's user namespace. Querying one's **own** user namespace cannot
reach oneself from one's parent. Thus this self-query fails with `EPERM` in a
child namespace too; it is not an initial-namespace detector. Even a privileged
caller must not interpret failure as a root-of-tree finding. Repeatedly walking
parents until failure is not proof that the last handle is initial. [U12][U17]

**Version-specific inode evidence:** v6.12 defines `PROC_USER_INIT_INO` internally
as `0xEFFFFFFD` (4026531837); `init_user_ns.ns.inum` uses it. v6.17 still initializes
that field the same way but aliases it to `USER_NS_INIT_INO`, now explicitly
published in `include/uapi/linux/nsfs.h`. Therefore it would be inaccurate to
claim the known number has no source basis, or that v6.17 keeps it only private.
For a genuine user-namespace handle on a source-matched kernel, this supplies
positive initial-namespace identity evidence. A portable claim across arbitrary
older/vendor kernels, untrusted procfs views, or fabricated path contents is not
established by these two tags. Keep source/version and handle-type provenance
with any such inference; selecting this or a trusted-reference method is an
interface/product choice outside this note. [I12][I17][F17][INIT12][INIT17]

## 4. Creator thread, not just process startup

`/proc/thread-self/` refers to the accessing thread and equals
`/proc/self/task/<tid>/`. `/proc/self/` refers to the accessing process; its status
is not a substitute for the worker's per-thread status. Thread-specific status
attributes can differ, and kernel `task_cap()` reads the selected task's
credentials. Consequently a helper thread or subprocess opening
`/proc/thread-self/status` observes **itself**, not the ring-creating worker.
[THREAD][SELF][STATUS][CAPS][ARRAY]

The defensible observational seam is the actual creator's setup event, with
thread identity, creator-thread status and namespace evidence associated with
that event. Earlier startup data can document inheritance assumptions but not
prove them. Separately read status, namespace handles, limits, and setup return
are not one atomic kernel snapshot; bracketing samples document ordering and
visible changes, not the absence of intervening changes. A setup failure also
must not be described as a successfully created accounted/bypassing ring.
These are measurement constraints, not a selected schema or implementation.
[C12][C17][K12][K17][THREAD]

## 5. Memlock reads and a soft-limit raise

`getrlimit(RLIMIT_MEMLOCK)` yields `rlim_cur` (enforced soft limit) and `rlim_max`
(hard ceiling), in **bytes**. `RLIM_INFINITY` explicitly means no limit; preserve
that semantic state rather than interpreting its representation as ordinary
finite bytes, signed `-1`, or zero. The kernel accounting here converts to pages
by shifting; byte observations are not already charged pages or remaining
headroom. Shared user-accounting consumption is additional information not
provided by `getrlimit()`. [LIMIT][R12][R17]

All threads in a process share resource limits. Raising soft to no more than the
existing hard limit does not require `CAP_SYS_RESOURCE`; raising hard requires
that capability in the initial user namespace. `CAP_IPC_LOCK` and
`CAP_SYS_RESOURCE` answer different questions. A successful soft raise therefore
proves neither capability nor accounting bypass. Other appropriately permitted
processes can use `prlimit()` to change limits. [LIMIT]

For any separately authorized raise, factual provenance requires distinguishing:

1. Successful pre-read soft/hard values, or the read error.
2. Whether a raise was attempted, the requested soft/hard values, and its actual
   return result/errno (no attempt is not successful execution).
3. Successful post-read soft/hard values, or its independent read error.
4. Their ordering relative to worker ring creation and subsequent observations.

These are distinct facts: request is not outcome; successful set is not a
successful readback; failed set does not establish unchanged state in the
presence of other writers. A post-read reports the state then, not permanent
state. Missing/failed reads must not become `0`, infinity, or “raise succeeded.”
Preserve finite values without truncation and label units explicitly. This
observability does not require or authorize performing a raise here. [LIMIT]

## Constraints and remaining unknowns

- Do not publish a capability-bypass Boolean without evidence supporting that
  exact claim; keep observed masks, namespace evidence, and conditional
  conclusions distinct. Even positive namespace-plus-bit evidence is not an
  observation of every security hook or the ring's internal state.
- No fail-open on missing fields: preserve unknown/error rather than silently
  assuming capability, initial membership, unlimited memlock, or a successful
  raise. Whether unknown blocks an operation is a separate product decision.
- Retain creation-time provenance separately from runtime capability/limit
  snapshots. Later capability changes and later limit changes have different
  effects in the matched sources.
- Upstream tag inspection is not a vendor/backport audit. Actual kernel match,
  procfs trust, deployed LSM policy, worker credential transitions, inherited-ring
  origins, concurrent limit writers, and execution-context attribution remain
  unknown here. No throughput, ENOMEM incidence, or runtime correctness result
  is inferred.

## Primary sources

Man-pages were fetched directly from the Linux man-pages project site; kernel
files were fetched from the official Torvalds repository at the named tags.
Three varied web queries covered namespace ancestry, thread capabilities, and
resource limits; the thread query had a provider error, so its primary man-pages
were fetched directly. Symbol names above locate the relevant passages.

[C12]: https://github.com/torvalds/linux/blob/v6.12/io_uring/io_uring.c
[C17]: https://github.com/torvalds/linux/blob/v6.17/io_uring/io_uring.c
[K12]: https://github.com/torvalds/linux/blob/v6.12/kernel/capability.c
[K17]: https://github.com/torvalds/linux/blob/v6.17/kernel/capability.c
[L12]: https://github.com/torvalds/linux/blob/v6.12/security/security.c
[L17]: https://github.com/torvalds/linux/blob/v6.17/security/security.c
[B12]: https://github.com/torvalds/linux/blob/v6.12/security/commoncap.c
[B17]: https://github.com/torvalds/linux/blob/v6.17/security/commoncap.c
[N12]: https://github.com/torvalds/linux/blob/v6.12/io_uring/notif.h
[N17]: https://github.com/torvalds/linux/blob/v6.17/io_uring/notif.h
[R12]: https://github.com/torvalds/linux/blob/v6.12/io_uring/rsrc.c
[R17]: https://github.com/torvalds/linux/blob/v6.17/io_uring/rsrc.c
[Q12]: https://github.com/torvalds/linux/blob/v6.12/include/linux/sched/signal.h
[Q17]: https://github.com/torvalds/linux/blob/v6.17/include/linux/sched/signal.h
[U12]: https://github.com/torvalds/linux/blob/v6.12/kernel/user_namespace.c
[U17]: https://github.com/torvalds/linux/blob/v6.17/kernel/user_namespace.c
[I12]: https://github.com/torvalds/linux/blob/v6.12/include/linux/proc_ns.h
[I17]: https://github.com/torvalds/linux/blob/v6.17/include/linux/proc_ns.h
[F17]: https://github.com/torvalds/linux/blob/v6.17/include/uapi/linux/nsfs.h
[INIT12]: https://github.com/torvalds/linux/blob/v6.12/kernel/user.c
[INIT17]: https://github.com/torvalds/linux/blob/v6.17/kernel/user.c
[CAPDEF]: https://github.com/torvalds/linux/blob/v6.17/include/uapi/linux/capability.h
[ARRAY]: https://github.com/torvalds/linux/blob/v6.17/fs/proc/array.c
[USERNS]: https://man7.org/linux/man-pages/man7/user_namespaces.7.html
[NS]: https://man7.org/linux/man-pages/man7/namespaces.7.html
[PARENT]: https://man7.org/linux/man-pages/man2/NS_GET_USERNS.2const.html
[PIDNS]: https://man7.org/linux/man-pages/man7/pid_namespaces.7.html
[THREAD]: https://man7.org/linux/man-pages/man5/proc_pid_task.5.html
[SELF]: https://man7.org/linux/man-pages/man5/proc_pid.5.html
[STATUS]: https://man7.org/linux/man-pages/man5/proc_pid_status.5.html
[CAPS]: https://man7.org/linux/man-pages/man7/capabilities.7.html
[LIMIT]: https://man7.org/linux/man-pages/man2/getrlimit.2.html
