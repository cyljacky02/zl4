# Optional kernel features decided on the probe ring: what the kernel says about a trial `IORING_REGISTER_NAPI`, `p->features` and the opcode probe (2026-11-02)

This is input for the decision #128 asks for. It does not make the decision.

#128 wants one startup module to decide every optional kernel feature a
configuration turns on. It would decide them on the probe ring that the main
thread sets up before any worker thread exists. Today each worker decides two of
them itself, in `Worker.init`:
- `recv_bundle`, from its own ring's `IORING_FEAT_RECVSEND_BUNDLE`;
- the NAPI knobs, by calling `IORING_REGISTER_NAPI` on its own ring.

Before any code changes, the issue asks two questions:

1. Is a trial `IORING_REGISTER_NAPI` on the probe ring a faithful stand-in for
   each worker's own registration? That registration depends on
   `CONFIG_NET_RX_BUSY_POLL`, and static tracking needs 6.13.
2. Do workers keep a defensive check, or trust the verdict entirely?

This note gives the kernel facts for both.
- Terms are those of [`CONTEXT.md`](../../CONTEXT.md): Kernel floor, Recommended
  kernel, Core kernel feature, Optional kernel feature.
- [ADR-0027](../adr/0027-kernel-support-policy.md) sets the floor at 6.12 and
  the recommended kernel at 6.18.y ≥ 6.18.60.

Out of scope:
- zero-copy slots (ADR-0026);
- memlock, which is frozen under Issue 77;
- ring setup itself, apart from one bullet in §11.

Tags, as in
[`2026-11-01-kernel-floor-candidates.md`](2026-11-01-kernel-floor-candidates.md):
- **[src]**: I read the source at the named tag.
- **[uapi]**: `include/uapi/linux/io_uring.h` at the named tag.
- **[commit]**: a commit message says it.
- **[inferred]**: my own deduction, not stated in any source.

Anything I could not verify is listed at the end.

Source snapshots, all fetched on 2026-11-02, mostly through the GitHub API.
git.kernel.org answered intermittently with 502 and supplied only some
`napi.c` and `napi.h` copies.
- **torvalds/linux** at the tags named inline, from v6.1 to v7.3, and at
  v7.4-rc1.
  - Linus tagged v7.4-rc1 on 2026-11-01, and it is master's tip
    (`6628e7d4c6b2`). So "master" in this note is v7.4-rc1.
  - Every file read at master is byte-identical to its v7.4-rc1 copy.
  - By containment, v7.4-rc1 has all five commits that the 2026-11-01 note
    could only place at "master": `937d38dcacd6`, `67bb1ad9a517`,
    `6e773b516150`, `8444de681a17` and [`9c151648780d`][9c15164]. It also has
    two later NAPI commits, [`21ed976c12f6`][21ed976] and
    [`e18504a4d378`][e18504a].
- **gregkh/linux** at the stable tips v6.12.115 (`03bae623ec32`) and v6.18.60
  (`f45ed76d6791`). For placements I also read:
  - v6.9.12 and v6.10.14, the last releases of their lines;
  - v6.12.113/.114, v6.18.32/.33 and v7.0.9/.10.
- **Files read:**
  - `io_uring/`: `napi.c`, `napi.h`, `register.c`, `io_uring.c`, `io_uring.h`,
    `opdef.c`, `tctx.c` and `Makefile`;
  - the uapi header;
  - `include/linux/`: `io_uring.h`, `lsm_hook_defs.h` and `syscalls.h`;
  - `kernel/fork.c` and `kernel/seccomp.c`, with
    `include/uapi/linux/seccomp.h`;
  - `net/Kconfig` and `net/core/sysctl_net_core.c`.
- **Diffs** between tags:
  - `napi.c` and `napi.h` are byte-identical from v6.15 through v7.0, and
    between v6.13 and v6.14.
  - v6.14 → v6.15 changes only the id check, to `napi_id_valid()`.
  - So a v6.13 or a v7.0 line number covers v6.13 to v7.0.
- **Commit containment:** the GitHub compare API. A commit is in a tag when the
  API reports `behind`.

zl4 code is cited at `7b5e74f`, the base of the #128 branch, which is the state
the issue describes.

## Headline findings

1. **What a registration's outcome depends on, and what it does not.** It
   depends on the following, none of which is ring size. [src] (§2–§5)
   - The kernel build: the opcode exists from 6.9; `CONFIG_NET_RX_BUSY_POLL`;
     which struct layout the kernel accepts.
   - One setup flag, `IORING_SETUP_IOPOLL`, refused from 6.11. zl4 never sets
     it.
   - The calling thread. On a `SINGLE_ISSUER` ring only the thread that
     created it may register; any other thread gets `-EEXIST`.
   - The ring's register restrictions (`-EACCES`).
   - The user pointers (`-EFAULT`), and any seccomp filter the calling thread
     runs under.

   No code on the registration path reads the entry counts, `CQSIZE`, `CLAMP`,
   `SUBMIT_ALL` or `DEFER_TASKRUN`.
2. **No capability, no sysctl and no allocation.**
   - Nothing on the registration path checks a capability or calls an LSM
     hook, at any version.
   - `net.core.busy_poll` only seeds the "previous settings" that the call
     writes back.
   - Choosing a tracking mode (`REGISTER_OP`) allocates nothing, so it cannot
     fail with `-ENOMEM`.

   [src] (§2)
3. **`busy_poll_to` is never refused.** It is silently capped at 10 000 µs by
   `df8599ee18c0`, in v7.1, 6.12.114, 6.18.33 and 7.0.10. A trial can see the
   cap only in what a second call writes back. [src + inferred] (§2)
4. **A kernel without `CONFIG_NET_RX_BUSY_POLL` answers `-EOPNOTSUPP`, at every
   version from 6.9 through v7.4-rc1.** The option has no prompt. It defaults
   to `y` unless the kernel is `PREEMPT_RT` with `NETCONSOLE`. [src] (§3)
5. **A static-tracking request in the 6.13 layout gets a clean `-EINVAL` on
   6.9 to 6.12.**
   - At 6.12.115, `op_param = 1` lands in the old `resv`. The kernel refuses
     before it writes anything back or stores anything.
   - Before 6.9 the opcode itself is unknown, which is also `-EINVAL`. So
     `-EINVAL` alone cannot tell "no NAPI" from "no static tracking".
   - From 6.13, dynamic and static registration go through the same function.
     They differ only in the `op_param` switch.

   [src + uapi] (§7)
6. **A trial leaves nothing behind.**
   - Registration writes only fields of the ring it is called on. Closing that
     ring frees them through `io_ring_ctx_free()` → `io_napi_free()`.
   - There is no global, per-socket or per-netns state.
   - A probe ring with no sockets never tracks a NAPI id and never busy-polls.

   [src + inferred] (§6)
7. **`p->features` is one unconditional constant per kernel build.**
   `IORING_FEAT_RECVSEND_BUNDLE` is in it from v6.10 (`2f9c9515bdfd`). The
   ring's flags, its size and the calling task have no effect on it. [src] (§8)
8. **`IORING_REGISTER_PROBE` never reads the ring.** Its opcode list is a
   build-time table. [src] (§9)
9. **Policy follows threads, not rings.** [src + commit] (§10)
   - Each thread inherits its creator's seccomp filter at `clone()`. A later
     filter reaches existing threads only with `SECCOMP_FILTER_FLAG_TSYNC`.
   - 7.0's per-task io_uring restrictions are inherited the same way. They are
     also copied into every ring the task creates.

## 1. What zl4 sends (at `7b5e74f`)

- **Probe ring.**
  - `sys.checkKernel` calls `io_uring_setup(2, …)` with
    `CLAMP | SUBMIT_ALL | SINGLE_ISSUER | DEFER_TASKRUN`
    (`src/sys.zig:845`, `:853-856`).
  - It runs on the main thread (`src/main.zig:184`), before `Workers.start`
    spawns any worker thread (`src/main.zig:266`, `src/workers.zig:97`).
- **Worker ring.**
  - It uses the same flags plus `CQSIZE`, with `cq_entries` twice
    `sq_entries` (`src/worker.zig:429-442`). `sq_entries` defaults to 4096
    (`src/config.zig:118`).
  - It is set up and registered on the worker's own thread, in `Worker.init`
    (`src/worker.zig:312`).
- **`recv_bundle`.** `Worker.init` tests bit 14 of its own ring's `features`
  (`src/worker.zig:335`).
- **Dynamic NAPI.** `sys.registerNapi` (`src/sys.zig:1128`) passes std's
  6.9-layout `io_uring_napi`, all zero except `busy_poll_to` and
  `prefer_busy_poll`, with `nr_args = 1`.
- **Static NAPI.** `sys.registerNapiStatic` (`:1168`) passes the 6.13 layout,
  `io_uring_napi_613` (`:1141`), with `opcode = 0` (`REGISTER_OP`) and
  `op_param = 1` (`TRACKING_STATIC`). Ids are added later, at run time, by
  `napiStaticAddId` (`:1182`).
- **What zl4's own code never does** (outside tests):
  - install a seccomp filter or set `NO_NEW_PRIVS`. The only uses are in tests
    (`src/sys.zig:1047-1093`; `src/workers.zig:545-546`, `:646-647`,
    `:892-893`);
  - register io_uring restrictions;
  - set `IOPOLL` or `R_DISABLED`.

  [src: `git grep` at `7b5e74f`]

## 2. `io_register_napi()` by version (question 1)

The checks run in the order listed. The first one that fails decides the
answer.

| Kernel | Checks, in order (errno) | Source |
|---|---|---|
| before 6.9 | Opcode 27 is unknown: `-EINVAL`, before any NAPI code runs (§4) | |
| v6.9, v6.10, 6.9.12 | `copy_from_user` (`-EFAULT`). Any of `pad[0..2]` or `resv` non-zero (`-EINVAL`). Write back the previous settings (`-EFAULT`). Store. | [napi.c v6.9 L217-237][napi6.9] |
| v6.11, v6.12, 6.10.14 | `IOPOLL` (`-EINVAL`, [L232-233 at v6.11][napi6.11]), then as above | [v6.12 L224-246][napi6.12] |
| 6.12.114 and later (6.12.115) | As v6.12, then `busy_poll_to = min(10000, …)` before the store | [v6.12.115 L225-249][napi6.12.115] |
| v6.13 to v7.0 | `IOPOLL` (`-EINVAL`). `copy_from_user` (`-EFAULT`). `pad[0..1]` or the now 32-bit `resv` non-zero (`-EINVAL`). Write back (`-EFAULT`). Then by `opcode`, below. | [v6.13 L266-324][napi6.13] |
| 6.18.33 and later (6.18.60), 7.0.10 and later | As v6.13, plus the cap in `io_napi_register_napi()` | [v6.18.60 L266-326][napi6.18.60] |
| v7.1 to v7.4-rc1 | As v6.13, with the cap. The mode is set to `INACTIVE` before the id list is freed, and written last (`b8c2e9e27636`) | [v7.4-rc1 L271-332][napi7.4] |

From v6.13, the `opcode` byte selects what happens next. Each case can fail
with `-EINVAL`:
- `REGISTER_OP`: `op_param` is neither `DYNAMIC` nor `STATIC`.
- `STATIC_ADD_ID` or `STATIC_DEL_ID`: the ring is not in static mode.
- Any other opcode.

The commits that shaped registration:

| Commit | First in | What it changed |
|---|---|---|
| [`8d0c12a80cde`][8d0c12a], [`ef1186c1a875`][ef1186c] | v6.9 | Added the opcode and `struct io_uring_napi`. |
| [`b4ccc4dd1330`][b4ccc4d] | v6.9 | Allowed `busy_poll_to = 0`. Moved the stores after the write-back: "This ensures that if the call fails, we'll be in the same state as we were before". [commit] |
| [`bd44d7e902c2`][bd44d7e] | v6.11. In 6.10.14, not in 6.9.12 | Refuses `IOPOLL` rings, because "there might be people who will mix up IOPOLL and netpoll". [commit] |
| [`6bf90bd8c58a`][6bf90bd] | v6.13 | Added `opcode`, `op_param` and static tracking. Never backported to 6.12.y: the 6.12.115 header still has the 6.9 layout ([uapi L773-778][u6.12.115-s]). |
| [`df8599ee18c0`][df8599e] | v7.1. 6.12.114, 6.18.33, 7.0.10 | Caps `busy_poll_to` at 10 ms, silently, because "there's no conditional rescheduling done within that loop". [commit] |
| [`b8c2e9e27636`][b8c2e9e] | v7.1. Not in 6.18.60 | Makes unregister clear tracked ids. Rechecks the mode under the lock before adding an id. |

What is **not** on the path at any version read [src]:
- **Capabilities and LSM hooks.** Nothing on the path calls `capable()` or a
  `security_*` hook. (`register.c`'s only capability checks, from v7.0, guard
  task restrictions, §10.)
- **Sysctls.**
  - `napi.c` reads one global, `sysctl_net_busy_poll`. That is
    `net.core.busy_poll` ([sysctl_net_core.c v6.12 L525-531][sysctl]).
  - It reads it only in `io_napi_init()`, when the ring is created
    ([v6.12.115 L190-198][napiinit6.12.115], [v7.4-rc1 L242-251][napi7.4]).
  - The value becomes the "previous" `busy_poll_to` that a ring's first
    registration writes back. It does not affect the outcome.
- **Value checks.** `busy_poll_to` is checked only by the cap.
  `prefer_busy_poll` is only reduced to a boolean with `!!`.
- **Allocation.** `REGISTER_OP` allocates nothing. Only `STATIC_ADD_ID`
  allocates, and it can fail several ways:
  - `kmalloc(…, GFP_NOWAIT)` fails: `-ENOMEM` ([v6.13 L41-82][napiadd6.13]);
  - the id is invalid: `-EINVAL`;
  - the id is already listed: `-EEXIST`;
  - from v7.1, the mode changed during the call: `-EINVAL`
    ([v7.1 L73-77][napiadd7.1]).

## 3. Built without `CONFIG_NET_RX_BUSY_POLL` (question 2)

- **Build rule.** `napi.o` is built only when the option is set
  (`obj-$(CONFIG_NET_RX_BUSY_POLL) += napi.o`, [Makefile v6.12 L19][mk6.12]).
- **The stubs.** Without the option, `napi.h` supplies inline stubs, and
  `io_register_napi()` and `io_unregister_napi()` return `-EOPNOTSUPP`:
  - v6.9 to v6.11: [v6.9 L74-77][napih6.9];
  - v6.12 to v7.0, including 6.12.115 and 6.18.60:
    [v6.12.115 L63-66][napih6.12.115];
  - v7.1 to v7.4-rc1: [v7.4-rc1 L65-68][napih7.4].

  So the answer has been `-EOPNOTSUPP` since the opcode first shipped, in v6.9.
  [src]
- **The option is not user-selectable.** It is `bool` with
  `default y if !PREEMPT_RT || (PREEMPT_RT && !NETCONSOLE)`, and has no prompt
  ([net/Kconfig v6.9 L328-330][kc6.9], unchanged at
  [v7.4-rc1 L349-351][kc7.4]). [src]

## 4. The syscall and `__io_uring_register()` (question 3)

These checks run before `io_register_napi()`:

| Check | Errno | Where (6.12.115 / v7.4-rc1) | Probe ring against a worker ring |
|---|---|---|---|
| `opcode >= IORING_REGISTER_LAST` | `-EINVAL` | syscall, [L606-607][reg6.12.115-sys] / [L1092-1093][reg7.4-sys] | Same kernel, same answer. |
| The fd is not an io_uring file | `-EBADF`, `-EOPNOTSUPP` | `io_uring_register_get_file()`, [L568-593][reg6.12.115-gf] | Each passes its own ring's fd. |
| The ring is dying | `-ENXIO`, behind `WARN_ON_ONCE` | [L378-379][reg6.12.115] / [L811-812][reg7.4] | Unreachable: "it can't be dying as we're holding a file ref here". |
| `SINGLE_ISSUER` and `submitter_task != current` | `-EEXIST` | [L381-382][reg6.12.115] / [L814-815][reg7.4] | Passes for both, because each ring is registered by the thread that created it. |
| Register restrictions | `-EACCES` | `ctx->restricted`, [L384-388][reg6.12.115]. From v7.0, `reg_restricted && !R_DISABLED` ([L736-740][reg7.0]). From v7.3, inherited task restrictions bind `R_DISABLED` rings too ([`6da8f402e362`][6da8f40]; [v7.4-rc1 L817-828][reg7.4]) | See §10. |
| `!arg \|\| nr_args != 1` | `-EINVAL` | the `IORING_REGISTER_NAPI` case, [L531-536][reg6.12.115-napi] / [L971-976][reg7.4-napi] | Same call shape. |

- **`submitter_task`.** `io_uring_create()` sets it when `SINGLE_ISSUER` is set
  without `R_DISABLED` ([io_uring.c v6.12.115 L3774-3776][iou6.12.115-f],
  [v7.4-rc1 L3321-3323][iou7.4-f]). [src]
- **Per-ring restrictions through 6.19.** A ring gets register restrictions
  only in three steps ([register.c v6.12.115 L105-198][reg6.12.115-restr]):
  1. it is created `R_DISABLED`;
  2. it registers `IORING_REGISTER_RESTRICTIONS`;
  3. it registers `IORING_REGISTER_ENABLE_RINGS`.

  zl4 does none of these. 7.0 adds task restrictions (§10). [src]
- **Other versions.** The same prologue, in the same order, is at
  - v6.9: [register.c L390-411][reg6.9];
  - v6.13: [L631-652][reg6.13];
  - 6.18.60: [L670-691][reg6.18.60];
  - v7.0: [L719-740][reg7.0].

  [src]
- **The unknown opcode before 6.9.** `IORING_REGISTER_NAPI` is 27
  ([uapi v6.9 L570-583][u6.9]). [src + uapi]
  - At v6.8, `IORING_REGISTER_LAST` is 27 ([uapi v6.8 L568-578][u6.8]), so the
    syscall returns `-EINVAL` ([register.c v6.8 L572-573][reg6.8]).
  - v6.6 makes the same check in `io_uring.c`
    ([L4578-4579][iou6.6]).
  - v6.1 has no early check. Its switch's `default:` returns `-EINVAL`
    ([io_uring.c v6.1 L4042-4043][iou6.1]).
- **No LSM hook on this path.** [src]
  - io_uring's LSM hooks are `uring_override_creds`, `uring_sqpoll` and
    `uring_cmd` ([lsm_hook_defs.h v6.12 L450-452][lsm6.12]). From v6.15 there
    is also `uring_allowed` ([`c6ad9fdbd44b`][c6ad9fd];
    [v7.4-rc1 L471-474][lsm7.4]).
  - `uring_allowed` runs only in `io_uring_setup()`, after the
    `kernel.io_uring_disabled` check
    ([io_uring.c v7.4-rc1 L3379-3406][iou7.4-allowed]).
  - None of them is called on the register path.

## 5. Ring size and setup flags (question 4)

- What the registration path reads, from the functions in §2 and §4 [src]:
  - `io_register_napi()` reads `ctx->flags & IORING_SETUP_IOPOLL`, and the
    ring's own NAPI fields for the write-back.
  - `__io_uring_register()` reads `ctx->refs`, `ctx->submitter_task` and the
    restriction state. From v7.0 it also reads `IORING_SETUP_R_DISABLED`.
  - Nothing reads the entry counts, the CQ size, `CLAMP`, `SUBMIT_ALL` or
    `DEFER_TASKRUN`. `SINGLE_ISSUER` matters only through `submitter_task`.
- So a 2-entry probe ring and a 4096-entry worker ring (CQ 8192, `CQSIZE`) with
  the same flags give the same answer, as long as each is registered by the
  thread that created it. [inferred from src]

## 6. Side effects and release (question 5)

- **What registration writes:** only fields of the ring's own `io_ring_ctx`.
  [src]
  - 6.9 to 6.12.y: `napi_busy_poll_to` (renamed `_dt` in 6.11),
    `napi_prefer_busy_poll` and `napi_enabled`.
  - From 6.13: `napi_busy_poll_dt`, `napi_prefer_busy_poll` and
    `napi_track_mode`. It also calls `io_napi_free(ctx)`, which frees that
    ring's own id list.
- **Nothing outside the ring.** `napi.c` and `napi.h` have no static key, touch
  no socket and keep no per-netns state. The only global they read is the
  sysctl in `io_napi_init()`. [src: v6.9, 6.12.115, v7.0, v7.4-rc1]
- **Busy polling needs ids on the same ring.** [src + inferred]
  - It runs only from a wait on that ring, and only while `ctx->napi_list` is
    non-empty (`io_napi()`, [napi.h v7.4-rc1 L24-35][napih7.4-gate]).
  - Dynamic tracking adds an id only when a socket-backed request on the ring
    arms poll (`io_napi_add()`). Static tracking adds one only through
    `STATIC_ADD_ID`.
  - A probe ring that never sees a socket keeps an empty list.
- **Release.** When the ring's last file reference is dropped,
  `io_uring_release()` calls `io_ring_ctx_wait_and_kill()`. That queues
  `io_ring_exit_work()` on a workqueue, which ends in `io_ring_ctx_free()` →
  `io_napi_free()`. [src]

  | Tag | Release path | `io_napi_free()` call |
  |---|---|---|
  | v7.4-rc1 | [L2584-2703][iou7.4-rel], [`io_ring_ctx_free` L2319-2370][iou7.4-free] | L2364 |
  | 6.12.115 | [L2970-3101][iou6.12.115-rel], [L2810-2860][iou6.12.115-free] | L2855 |
  | v6.9, v6.10, v6.13, 6.18.60, v7.0 | `io_ring_ctx_free()` | L2931, L2679, L2761, L3039, L2195 |

  The free runs on a workqueue, so it can finish after `close()` has
  returned.
- **Every ring starts fresh.** `io_ring_ctx_alloc()` calls `io_napi_init()` for
  every new ring (6.12.115 L344, v7.4-rc1 L295). The ring gets an empty list,
  mode `INACTIVE` (from 6.13), and its busy-poll time from `net.core.busy_poll`.
  [src]
- **So a trial cannot change a later worker's outcome.** It writes only the
  probe ring's state, and no path leads from one ring's NAPI state to
  another's. This holds whether or not the probe's exit work has run yet.
  [inferred from src]

## 7. The 6.13 layout before 6.13, and static against dynamic after it (question 6)

| Bytes | 6.9–6.12 struct ([uapi v6.9 L712-717][u6.9-s]; 6.12.115 [L773-778][u6.12.115-s]) | 6.13+ struct ([uapi v6.13 L817-851][u6.13-s]) | zl4 dynamic | zl4 static |
|---|---|---|---|---|
| 0–3 | `busy_poll_to` | `busy_poll_to` | µs | µs |
| 4 | `prefer_busy_poll` | `prefer_busy_poll` | 0/1 | 0/1 |
| 5 | `pad[0]` | `opcode` | 0 | 0 (`REGISTER_OP`) |
| 6–7 | `pad[1]`, `pad[2]` | `pad[0]`, `pad[1]` | 0 | 0 |
| 8–11 | `__u64 resv` | `op_param` | 0 | 1 (`TRACKING_STATIC`) |
| 12–15 | (`resv`, continued) | `__u32 resv` | 0 | 0 |

- **6.9 to 6.12, checked at 6.12.115** ([napi.c][napi6.12.115]). [src + uapi]
  - zl4's static request passes the `IOPOLL` check (L233-234) and
    `copy_from_user` (L235-236).
  - Then `napi.pad[0] || napi.pad[1] || napi.pad[2] || napi.resv` is true,
    because `resv` holds `op_param = 1`, so the call returns `-EINVAL`
    (L237-238).
  - That happens before the write-back (L240-241), the cap (L244) and the
    stores (L245-247). Neither the ring nor the caller's struct changes.
  - v6.9 (L227-228) and v6.12 (L236-237) behave the same way.
- **The refusal does not rest on `opcode`.** zl4's static request has
  `opcode = 0`, so `pad[0]` alone would not refuse it; `op_param` does. Bytes
  8–11 lie inside the old 8-byte `resv` whatever the byte order.
  [inferred from the layout]
- **From 6.13, one path for both.** [src]
  - zl4's dynamic and static requests both have `opcode = 0`. Both pass the same
    checks (v6.13 L300-308) and reach `io_napi_register_napi()`.
  - That function branches on the mode only in `switch (napi->op_param)`
    (L269-275). It then stores `op_param` as `napi_track_mode` (L278).
  - The same holds at v7.4-rc1 (L274-287).
- **What `-EINVAL` cannot tell apart.** On a kernel that refuses the static
  request, the errno does not give the reason: a pre-6.9 kernel and the 6.9–6.12
  pad check both answer `-EINVAL`. The dynamic layout separates them. It
  succeeds on 6.9 to 6.12, with the option, and fails `-EINVAL` before 6.9.
  [inferred from src]

## 8. `p->features` (question 7)

| Tag | `p->features =` | `IORING_FEAT_RECVSEND_BUNDLE` |
|---|---|---|
| v6.9 | [io_uring.c L3991-3997][iou6.9-f] | absent |
| v6.10 | [L3566-3573][iou6.10-f] | present |
| 6.12.115 | [L3760-3767][iou6.12.115-f] | present |
| v6.13 | [L3729-3736][iou6.13-f] | present |
| 6.18.60 | [L3819][iou6.18.60-f], set to `IORING_FEAT_FLAGS` ([io_uring.h L20-37][ioh6.18.60]) | present |
| v7.0 | [L3017][iou7.0-f], set to [io_uring.h L35-52][ioh7.0] | present |
| v7.4-rc1 | [L3314][iou7.4-f], set to [io_uring.h L36-53][ioh7.4] | present |

- **One unconditional assignment.** In each version, `io_uring_create()`
  assigns `p->features` once, without a condition, to an OR of constants. It is
  the only write to `p->features` in `io_uring.c`. [src]
- **When it is set.** The assignment comes after the rings and the SQPOLL state
  have been allocated, and `p->features` is copied out with the rest of
  `params` (v7.0 L3009-3019; 6.12.115 L3725-3769). [src]
- **`IORING_FEAT_FLAGS`.** It arrived in 6.18 ([`63805d0a9b96`][63805d0]) and
  is a plain OR, with no `#if`. [src]
- **The same word for every ring.** No flag, size or task enters the
  assignment, so the probe ring's `features` is the word every worker ring gets
  from the same kernel. [src]
- **Where bit 14 came from.** [`2f9c9515bdfd`][2f9c951] ("io_uring/net:
  support bundles for recv") defines it in the uapi header and ORs it into
  `p->features`. It is in v6.10 and not in v6.9. [commit diff + containment]

## 9. `IORING_REGISTER_PROBE` (question 8)

- **`io_probe()` never reads the ring.** It takes `ctx` but never uses it
  ([register.c v6.12.115 L35-72][probe6.12.115],
  [v7.4-rc1 L41-74][probe7.4]). [src]
- **The list is fixed at build time.** An opcode is listed when
  `io_issue_defs[op].prep != io_eopnotsupp_prep`
  ([opdef.c v6.12 L754-760][opdef6.12], [v7.4-rc1 L861-867][opdef7.4]). The
  build sets that with `#if defined(CONFIG_NET)` and similar blocks. So the
  list does not depend on setup flags. [src]
- **It is not a permission.** A ring with SQE restrictions still lists an
  opcode that it then refuses with `-EACCES` at submission
  ([io_uring.c 6.12.115 L2126-2127][iou6.12.115-acc],
  [v7.0 L1778-1779][iou7.0-acc]). [src + inferred]

## 10. Seccomp and io_uring task restrictions across threads (question 9)

- **Seccomp at `clone()`.** `copy_process()` calls `copy_seccomp()`, which
  gives every new task, thread or process, the filter of the task that created
  it (`p->seccomp = current->seccomp`). [src]
  - v6.12: [fork.c L1887-1918][fork6.12], called at L2546.
  - v7.4-rc1: [L1804-1835][fork7.4], called at L2522.
- **A later filter.** `seccomp_attach_filter()` attaches a new filter to
  `current` only (`current->seccomp.filter = filter`). It reaches other threads
  only with `SECCOMP_FILTER_FLAG_TSYNC`, through `seccomp_sync_threads()` and
  its `for_each_thread` loop ([seccomp.c v6.12 L889-939][sec6.12],
  [L597-653][secsync6.12]). [src]
- **What a filter can see.** It sees the syscall number, the six arguments and
  the instruction pointer (`struct seccomp_data`,
  [uapi seccomp.h v6.12 L62-67][secu6.12]). So a filter could tell the probe's
  call from a worker's by fd, struct address or call site. [src + inferred]
- **io_uring task restrictions, from v7.0** ([`ed82f35b926b`][ed82f35],
  [`9fd99788f3e5`][9fd9978]). [src + commit]
  - **Registration.** `io_uring_register(-1, IORING_REGISTER_RESTRICTIONS, …)`
    attaches restrictions to the calling task
    ([register.c v7.0 L201-240][reg7.0-task]). It needs `no_new_privs` or
    `CAP_SYS_ADMIN`, and a task can do it only once.
  - **Inheritance at `clone()`.** `copy_process()` calls `io_uring_fork()`,
    which gives the child a copy ([fork.c v7.0 L2129-2133][fork7.0];
    [tctx.c v7.0 L374-388][tctx7.0]; [include/linux/io_uring.h v7.0
    L32-37][liou7.0]).
  - **Inheritance by rings.** `io_uring_create()` copies them into every ring
    the task creates ([io_uring.c v7.0 L2994-2998][iou7.0-clone]). At
    v7.4-rc1 the copy is at L3294-3295, and the ring is marked
    `IO_RING_F_RESTRICT_INHERITED` at L3224-3226.
  - **The commit's own words:** "Once done, any ring created will inherit these
    restrictions … inherited on fork for its children. Children may only
    further restrict operations, not extend them."

## 11. What this means for the two open questions

### Is a trial on the probe ring a faithful stand-in? (question 1) [inferred, from §2–§10]

- **For `recv_bundle`, exactly.**
  - `features` is one constant per kernel build (§8), so the probe ring's word
    equals every worker ring's.
  - The one per-worker input left in `Worker.init` is `ring_fallback`
    (`src/worker.zig:339`). That is the result of the worker's own setup, not a
    feature bit.
- **For NAPI, every kernel-side input is the same** for the probe's trial and a
  worker's call:
  - the kernel build: the opcode range, `CONFIG_NET_RX_BUSY_POLL` and the
    accepted layout;
  - the setup flags: neither ring has `IOPOLL`.

  No capability, sysctl, ring size or allocation enters (§2, §5). This holds
  under two conditions:
  - The trial uses the same layout and mode as the worker: the 6.13 layout
    with `op_param = 1` for static, the zeroed 6.9 layout for dynamic.
  - The trial is issued by the thread that created the probe ring. Any other
    thread gets `-EEXIST` (§4).

  The `busy_poll_to` and `prefer_busy_poll` values need not match. They never
  change the outcome (§2), only what a later call writes back, which is where
  the cap shows.
- **Three differences remain**, all of them policy rather than kernel version or
  build:
  1. **Seccomp state** that differs between the main thread when the trial runs
     and a worker when it registers. A filter attached after the trial reaches a
     worker in three ways:
     - attached to the main thread before the worker's `clone()`;
     - attached to the worker itself;
     - attached on any thread with TSYNC.

     So does a filter that keys on the fd, the struct address or the call site
     (§10).
  2. **From 7.0, io_uring task restrictions** registered after the trial and
     before a worker creates its ring. They can be registered on the main
     thread before the `clone()`, or on the worker itself (§10).
  3. **Per-ring restrictions.** These need `R_DISABLED` and an explicit
     registration, and zl4 uses neither (§4).
- **The trial's side effects** stay on the probe ring and are released with it
  (§6).

### What a worker can still meet at its own registration (question 2) [inferred]

| A worker sees | Cause | Kernel property? |
|---|---|---|
| `-EEXIST` | The registration was issued from a thread other than the ring's creator. | No: a thread-placement error in zl4. |
| `-EACCES` | The worker's ring has register restrictions the probe ring lacked: 7.0 task restrictions, or per-ring ones. | No: a policy set inside the process. |
| Any errno, or a kill | A seccomp filter that applies to the worker but did not apply to the trial, or one keyed on fd, address or call site. | No: a policy. |
| `-EFAULT` | A bad struct pointer in the worker's call. | No: a bug in zl4. |
| `-ENXIO` | The ring is dying. | Unreachable while the fd is held. |
| `-EINVAL`, `-EOPNOTSUPP` | Only a struct that differs from the trial's, or a seccomp filter returning those errnos. | No. |

- **None of these is a kernel version or build property.** On a kernel where
  the trial succeeded, each needs a different struct, a different thread, a
  policy change between the trial and the worker's call, or a bug.
- **The cap is the same on both sides.** It applies to the probe ring and the
  workers alike, and refuses neither (§2).
- **Run-time failures the trial does not cover.** After `Worker.init`, static
  mode adds ids with `STATIC_ADD_ID` at run time. That can still fail with
  `-ENOMEM` (`GFP_NOWAIT`), `-EINVAL` or `-EEXIST`. `-EINVAL` means an invalid
  id, or, from v7.1, a mode change during the call (§2). A trial at startup
  does not exercise any of these.
- **Ring setup is a separate call.** Each worker runs its own
  `io_uring_setup()`, and the probe ring's setup bears on it only as long as
  nothing has changed in between. Whether something can change is outside this
  note. [src + inferred]
  - `io_uring_allowed()` evaluates these per call
    ([io_uring.c v7.4-rc1 L3379-3399][iou7.4-allowed]):
    `kernel.io_uring_disabled`, the caller's group, `CAP_SYS_ADMIN`, and the
    `uring_allowed` LSM hook.
  - Its allocation grows with the number of entries.

Two smaller findings from the reading [src]. This note edits neither file.
- **The `IOPOLL` claim in `sys.zig`.** `src/sys.zig:1124` says registration
  fails `-EINVAL` on "an IOPOLL ring". That is true from 6.11, and in 6.10.14.
  It is not true on 6.9 or 6.10. zl4 never sets `IOPOLL`.
- **Where `-EACCES` can come from.** On `io_uring_register`, `-EACCES` can come
  from io_uring's own register restrictions (§4). It is not only "a seccomp
  profile or a security module", as `checkKernel`'s refusal text says
  (`src/sys.zig:903`).

## Not verified, or not examined

- **No kernel was booted.** Everything above comes from reading source at tags.
  The repo's NAPI tests in `src/sys.zig` exercise registration on the CI
  kernel; I did not run them.
- **Vendor kernels.** I read none of these trees: Debian 13's 6.12.y,
  RHEL/Alma/Rocky 10, SLES 16, Ubuntu. A vendor backport could carry NAPI or
  static tracking with different checks, or a different `features` word.
- **Stable sublevels.**
  - 6.12.y and 6.18.y were read at their tips and at the cap boundaries:
    .113/.114, .32/.33, and 7.0.9/.10.
  - The first 6.10.y release with `bd44d7e902c2` was not located. Only 6.10.14,
    the line's last release, was read.
- **Distribution configs.** I did not check whether any kernel zl4 meets is
  `PREEMPT_RT` with `NETCONSOLE`, which would have no
  `CONFIG_NET_RX_BUSY_POLL`.
- **Privileged per-call failure.** Syscall entry points can be made to fail by
  error injection: `__SYSCALL_DEFINEx` declares
  `ALLOW_ERROR_INJECTION(sys##name, ERRNO)`
  ([include/linux/syscalls.h v7.4-rc1 L257][sysc7.4]). So a privileged agent,
  such as `fail_function` or a BPF override, could fail any single call.
  Kernel live patching is a similar case. Neither was examined further.
- **Task restrictions across `execve()`.** I did not check whether 7.0's
  per-task io_uring restrictions survive `execve()`. If a launcher set them
  before exec, they would reach the probe and the workers alike (§10).
- **Byte order.** The overlay argument in §7 is [inferred] for big-endian. Only
  the source was read.
- **Later 7.4 release candidates.** "Master" is v7.4-rc1 (`6628e7d4c6b2`,
  2026-11-01). Changes after rc1 are not covered.

## Primary links

[napi6.9]: https://github.com/torvalds/linux/blob/v6.9/io_uring/napi.c#L217-L237
[napi6.11]: https://github.com/torvalds/linux/blob/v6.11/io_uring/napi.c#L232-L233
[napi6.12]: https://github.com/torvalds/linux/blob/v6.12/io_uring/napi.c#L224-L246
[napi6.12.115]: https://github.com/gregkh/linux/blob/v6.12.115/io_uring/napi.c#L225-L249
[napiinit6.12.115]: https://github.com/gregkh/linux/blob/v6.12.115/io_uring/napi.c#L190-L216
[napi6.13]: https://github.com/torvalds/linux/blob/v6.13/io_uring/napi.c#L266-L324
[napiadd6.13]: https://github.com/torvalds/linux/blob/v6.13/io_uring/napi.c#L41-L82
[napi6.18.60]: https://github.com/gregkh/linux/blob/v6.18.60/io_uring/napi.c#L266-L326
[napiadd7.1]: https://github.com/torvalds/linux/blob/v7.1/io_uring/napi.c#L73-L77
[napi7.4]: https://github.com/torvalds/linux/blob/v7.4-rc1/io_uring/napi.c#L242-L332
[napih6.9]: https://github.com/torvalds/linux/blob/v6.9/io_uring/napi.h#L74-L77
[napih6.12.115]: https://github.com/gregkh/linux/blob/v6.12.115/io_uring/napi.h#L63-L66
[napih7.4]: https://github.com/torvalds/linux/blob/v7.4-rc1/io_uring/napi.h#L65-L68
[napih7.4-gate]: https://github.com/torvalds/linux/blob/v7.4-rc1/io_uring/napi.h#L24-L35
[mk6.12]: https://github.com/torvalds/linux/blob/v6.12/io_uring/Makefile#L19
[kc6.9]: https://github.com/torvalds/linux/blob/v6.9/net/Kconfig#L328-L330
[kc7.4]: https://github.com/torvalds/linux/blob/v7.4-rc1/net/Kconfig#L349-L351
[sysctl]: https://github.com/torvalds/linux/blob/v6.12/net/core/sysctl_net_core.c#L525-L531
[iou6.1]: https://github.com/torvalds/linux/blob/v6.1/io_uring/io_uring.c#L4042-L4043
[iou6.6]: https://github.com/torvalds/linux/blob/v6.6/io_uring/io_uring.c#L4578-L4579
[reg6.8]: https://github.com/torvalds/linux/blob/v6.8/io_uring/register.c#L572-L573
[reg6.9]: https://github.com/torvalds/linux/blob/v6.9/io_uring/register.c#L390-L411
[reg6.12.115]: https://github.com/gregkh/linux/blob/v6.12.115/io_uring/register.c#L367-L388
[reg6.12.115-napi]: https://github.com/gregkh/linux/blob/v6.12.115/io_uring/register.c#L531-L536
[reg6.12.115-gf]: https://github.com/gregkh/linux/blob/v6.12.115/io_uring/register.c#L568-L593
[reg6.12.115-sys]: https://github.com/gregkh/linux/blob/v6.12.115/io_uring/register.c#L595-L621
[reg6.12.115-restr]: https://github.com/gregkh/linux/blob/v6.12.115/io_uring/register.c#L105-L198
[reg6.13]: https://github.com/torvalds/linux/blob/v6.13/io_uring/register.c#L631-L652
[reg6.18.60]: https://github.com/gregkh/linux/blob/v6.18.60/io_uring/register.c#L670-L691
[reg7.0]: https://github.com/torvalds/linux/blob/v7.0/io_uring/register.c#L719-L740
[reg7.0-task]: https://github.com/torvalds/linux/blob/v7.0/io_uring/register.c#L201-L240
[reg7.4]: https://github.com/torvalds/linux/blob/v7.4-rc1/io_uring/register.c#L800-L828
[reg7.4-napi]: https://github.com/torvalds/linux/blob/v7.4-rc1/io_uring/register.c#L971-L976
[reg7.4-sys]: https://github.com/torvalds/linux/blob/v7.4-rc1/io_uring/register.c#L1081-L1113
[probe6.12.115]: https://github.com/gregkh/linux/blob/v6.12.115/io_uring/register.c#L35-L72
[probe7.4]: https://github.com/torvalds/linux/blob/v7.4-rc1/io_uring/register.c#L41-L74
[iou6.9-f]: https://github.com/torvalds/linux/blob/v6.9/io_uring/io_uring.c#L3991-L3997
[iou6.10-f]: https://github.com/torvalds/linux/blob/v6.10/io_uring/io_uring.c#L3566-L3573
[iou6.12.115-f]: https://github.com/gregkh/linux/blob/v6.12.115/io_uring/io_uring.c#L3760-L3776
[iou6.13-f]: https://github.com/torvalds/linux/blob/v6.13/io_uring/io_uring.c#L3729-L3736
[iou6.18.60-f]: https://github.com/gregkh/linux/blob/v6.18.60/io_uring/io_uring.c#L3819
[iou7.0-f]: https://github.com/torvalds/linux/blob/v7.0/io_uring/io_uring.c#L3017
[iou7.4-f]: https://github.com/torvalds/linux/blob/v7.4-rc1/io_uring/io_uring.c#L3314-L3323
[ioh6.18.60]: https://github.com/gregkh/linux/blob/v6.18.60/io_uring/io_uring.h#L20-L37
[ioh7.0]: https://github.com/torvalds/linux/blob/v7.0/io_uring/io_uring.h#L35-L52
[ioh7.4]: https://github.com/torvalds/linux/blob/v7.4-rc1/io_uring/io_uring.h#L36-L53
[iou6.12.115-free]: https://github.com/gregkh/linux/blob/v6.12.115/io_uring/io_uring.c#L2810-L2860
[iou6.12.115-rel]: https://github.com/gregkh/linux/blob/v6.12.115/io_uring/io_uring.c#L2970-L3101
[iou7.4-free]: https://github.com/torvalds/linux/blob/v7.4-rc1/io_uring/io_uring.c#L2319-L2370
[iou7.4-rel]: https://github.com/torvalds/linux/blob/v7.4-rc1/io_uring/io_uring.c#L2584-L2703
[iou7.4-allowed]: https://github.com/torvalds/linux/blob/v7.4-rc1/io_uring/io_uring.c#L3379-L3406
[iou7.0-clone]: https://github.com/torvalds/linux/blob/v7.0/io_uring/io_uring.c#L2994-L2998
[iou6.12.115-acc]: https://github.com/gregkh/linux/blob/v6.12.115/io_uring/io_uring.c#L2126-L2127
[iou7.0-acc]: https://github.com/torvalds/linux/blob/v7.0/io_uring/io_uring.c#L1778-L1779
[opdef6.12]: https://github.com/torvalds/linux/blob/v6.12/io_uring/opdef.c#L754-L760
[opdef7.4]: https://github.com/torvalds/linux/blob/v7.4-rc1/io_uring/opdef.c#L861-L867
[fork6.12]: https://github.com/torvalds/linux/blob/v6.12/kernel/fork.c#L1887-L1918
[fork7.0]: https://github.com/torvalds/linux/blob/v7.0/kernel/fork.c#L2129-L2133
[fork7.4]: https://github.com/torvalds/linux/blob/v7.4-rc1/kernel/fork.c#L1804-L1835
[sec6.12]: https://github.com/torvalds/linux/blob/v6.12/kernel/seccomp.c#L889-L939
[secsync6.12]: https://github.com/torvalds/linux/blob/v6.12/kernel/seccomp.c#L597-L653
[secu6.12]: https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/seccomp.h#L62-L67
[tctx7.0]: https://github.com/torvalds/linux/blob/v7.0/io_uring/tctx.c#L374-L388
[liou7.0]: https://github.com/torvalds/linux/blob/v7.0/include/linux/io_uring.h#L32-L37
[lsm6.12]: https://github.com/torvalds/linux/blob/v6.12/include/linux/lsm_hook_defs.h#L450-L452
[lsm7.4]: https://github.com/torvalds/linux/blob/v7.4-rc1/include/linux/lsm_hook_defs.h#L471-L474
[sysc7.4]: https://github.com/torvalds/linux/blob/v7.4-rc1/include/linux/syscalls.h#L257
[u6.8]: https://github.com/torvalds/linux/blob/v6.8/include/uapi/linux/io_uring.h#L568-L578
[u6.9]: https://github.com/torvalds/linux/blob/v6.9/include/uapi/linux/io_uring.h#L570-L583
[u6.9-s]: https://github.com/torvalds/linux/blob/v6.9/include/uapi/linux/io_uring.h#L712-L717
[u6.12.115-s]: https://github.com/gregkh/linux/blob/v6.12.115/include/uapi/linux/io_uring.h#L773-L778
[u6.13-s]: https://github.com/torvalds/linux/blob/v6.13/include/uapi/linux/io_uring.h#L817-L851
[8d0c12a]: https://github.com/torvalds/linux/commit/8d0c12a80cdeb80d5e0510e96d38fe551ed8e9b5
[ef1186c]: https://github.com/torvalds/linux/commit/ef1186c1a875bfa8a8cbfc2a9670b14b082187a9
[b4ccc4d]: https://github.com/torvalds/linux/commit/b4ccc4dd1330a4d0db6aa4c6781631d1bab76c45
[bd44d7e]: https://github.com/torvalds/linux/commit/bd44d7e902c2b34c217d3b48874b079760ca7b6e
[6bf90bd]: https://github.com/torvalds/linux/commit/6bf90bd8c58a305994948eb3409d91a7d8f2edae
[df8599e]: https://github.com/torvalds/linux/commit/df8599ee18c0e5fe343ffe0b4c379636b8bb839a
[b8c2e9e]: https://github.com/torvalds/linux/commit/b8c2e9e27636b92dc96c12f16894cbc60c58a306
[2f9c951]: https://github.com/torvalds/linux/commit/2f9c9515bdfde9e4df1f35782284074d3625ff8a
[63805d0]: https://github.com/torvalds/linux/commit/63805d0a9b9670ade00c4f49e4fe093668b31ba5
[c6ad9fd]: https://github.com/torvalds/linux/commit/c6ad9fdbd44b78f51fa50138247694774ab99e97
[ed82f35]: https://github.com/torvalds/linux/commit/ed82f35b926b2e505c14b7006473614b8f58b4f4
[9fd9978]: https://github.com/torvalds/linux/commit/9fd99788f3e5a129908c242bb29946077ca46611
[6da8f40]: https://github.com/torvalds/linux/commit/6da8f402e362b2f546e2efb7167fc9597aef6faf
[9c15164]: https://github.com/torvalds/linux/commit/9c151648780d89e5446e5f89f3fa2e416c3bb911
[21ed976]: https://github.com/torvalds/linux/commit/21ed976c12f6b77d7ea028a4fe9a08e69a56179f
[e18504a]: https://github.com/torvalds/linux/commit/e18504a4d378b4c9e1ee522ae7fc18cac8b1fc82
