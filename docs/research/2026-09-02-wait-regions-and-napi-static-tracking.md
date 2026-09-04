# Registered wait regions and NAPI static tracking (6.13), from primary sources (2026-09-02)

Track C research for the two remaining 6.13 features. Everything below was
checked against the kernel source at named tags, kernel commit messages, or
liburing source/man pages. Each claim is tagged: **[src]** = verified by
reading the source at the named tag/branch; **[commit]** = stated in a kernel
commit message; **[man]** = liburing man page; **[inferred]** = my deduction,
not stated anywhere. Anything unverifiable is listed at the end.

Source snapshots read (all fetched 2026-09-02):

- `include/uapi/linux/io_uring.h`, `io_uring/io_uring.c`,
  `io_uring/register.c`, `io_uring/napi.c`, `io_uring/napi.h` at
  torvalds/linux tags `v6.12`, `v6.13`, `v6.17`, and `master`; plus
  `io_uring/memmap.c`, `io_uring/poll.c`, `net/core/dev.c`,
  `include/net/busy_poll.h` at `v6.13`, and `v6.13-rc1`'s uapi header
  (`https://raw.githubusercontent.com/torvalds/linux/<tag>/...`,
  rc1 via `https://git.kernel.org/.../plain/...?h=v6.13-rc1`)
- stable branch `linux-6.12.y` at 6.12.108: `io_uring/napi.c`,
  `include/uapi/linux/io_uring.h`
  (`https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/plain/...?h=linux-6.12.y`)
- liburing `master`: `src/queue.c`, `src/register.c`, `src/setup.c`,
  `src/include/liburing.h`, `src/include/liburing/io_uring.h`,
  `test/reg-wait.c`, `test/napi-test.c`, `examples/reg-wait.c`,
  `man/io_uring_submit_and_wait_reg.3`, `man/io_uring_register_region.3`,
  `man/io_uring_register_wait_reg.3`, `man/io_uring_register_napi.3`,
  `CHANGELOG`
- commit history via the GitHub API on torvalds/linux
  (`commits?path=io_uring/register.c` and `?path=io_uring/napi.c`)

Headline findings, before the details:

1. **`IORING_REGISTER_CQWAIT_REG` never shipped in any released kernel —
   not even an rc.** Jens's original fixed-wait-region opcode
   ([`aa00f67adc2c`](https://github.com/torvalds/linux/commit/aa00f67adc2c0d6439f81b5a81ff181377c47a7e),
   authored 2024-10-22) lived 24 days in the io_uring development tree
   before Pavel Begunkov disabled it
   ([`83e041522eb9`](https://github.com/torvalds/linux/commit/83e041522eb9c45479f4490b212687cf1e7e9999),
   2024-11-15) and rebuilt it on generic memory regions
   ([`93238e661855`](https://github.com/torvalds/linux/commit/93238e66185524aad925acefb2312203b9e26d63),
   [`d617b3147d54`](https://github.com/torvalds/linux/commit/d617b3147d54c42351eac63b5398d4ddf4f4011b)).
   `v6.13-rc1` already contains `IORING_REGISTER_MEM_REGION = 34` and zero
   occurrences of `CQWAIT` — the register opcode number 34 was reassigned
   in-tree before the merge window closed. Anything describing
   `IORING_REGISTER_CQWAIT_REG` (including this task's own framing, and the
   LWN-era coverage from October 2024) describes an API that never existed
   in a release. The uAPI that *did* ship in 6.13 —
   `IORING_REGISTER_MEM_REGION` + `IORING_MEM_REGION_REG_WAIT_ARG` +
   `IORING_ENTER_EXT_ARG_REG` — is unchanged through `v6.17` and current
   `master`. It was reworked *into* 6.13, not out of it. **[src + commit]**
2. **Wait regions only remove work from the `IORING_ENTER_EXT_ARG` path,
   and zl4 does not use that path.** The non-EXT_ARG branch of
   `io_get_ext_arg()` is, in its entirety:
   `ext_arg->sig = (const sigset_t __user *) argp; return 0;` — with
   zl4's `submit_and_wait(1)` passing a NULL argp, the enter performs zero
   copies, zero validation, and `io_cqring_wait()` then skips the sigmask
   entirely (`if (ext_arg->sig)`). There is nothing for a wait region to
   save. **[src: v6.13 io_uring.c:3262–3268, 2549–2560]**
3. **What static NAPI tracking actually skips is bookkeeping, not polling.**
   The busy-poll loop is byte-identical in both modes (same
   `napi_busy_loop_rcu()` call, same budget, same `prefer_busy_poll`).
   Dynamic mode additionally runs `io_napi_add()` on every poll arm *and
   every multishot poll re-trigger* — socket deref, `sk_napi_id` read, RCU
   hash lookup, a `WRITE_ONCE` timeout refresh per event (kmalloc +
   spinlock the first time an id is seen) — plus a staleness scan with a
   spinlocked removal pass inside the busy loop itself. Static mode
   replaces all of it with one `READ_ONCE` mode compare. **[src: v6.13
   napi.h:42–53, napi.c:163–202]**
4. **liburing has no static-tracking support at all.** Its bundled
   `io_uring.h` still carries the pre-6.13 `io_uring_napi` layout
   (`pad[3]`, no `opcode`/`op_param`), there is no helper, and
   `test/napi-test.c` doesn't touch it. zl4's roll-your-own `sys.zig`
   approach is the only option regardless of language. **[src: liburing
   master src/include/liburing/io_uring.h:906–911]**
5. **Neither feature is in stable 6.12.y** — checked at 6.12.108: no
   `TRACKING_STATIC`, no `MEM_REGION`, no `EXT_ARG_REG`. Unlike the
   recv/send bundle machinery, which Jens backports to 6.12 LTS nearly
   wholesale (see the 2026-09-02 bundle doc), these two never went back.
   The rental-fleet 6.12 boxes cannot run either feature; CI's 6.17 and
   the 7.1.8 box have both. **[src: linux-6.12.y napi.c + uapi greps]**

## 1. Wait regions: the shipped uAPI (v6.13)

**What is registered: one memory region per ring, flagged as the wait-arg
region.** `IORING_REGISTER_MEM_REGION` (opcode 34) takes:

```c
struct io_uring_mem_region_reg {
	__u64 region_uptr; /* struct io_uring_region_desc * */
	__u64 flags;       /* IORING_MEM_REGION_REG_WAIT_ARG */
	__u64 __resv[2];
};
struct io_uring_region_desc {
	__u64 user_addr;
	__u64 size;
	__u32 flags;       /* IORING_MEM_REGION_TYPE_USER */
	__u32 id;
	__u64 mmap_offset;
	__u64 __resv[4];
};
```

In v6.13 the region must be user memory (`IORING_MEM_REGION_TYPE_USER` is
the only type accepted by `io_create_region()`), page-aligned in both
address and size; the kernel pins the pages (`io_pin_pages`) and `vmap`s
them, so later reads from the wait path are plain kernel-memory loads.
**[src: v6.13 uapi:652–675, memmap.c:219–272, register.c:586–630]**

Constraints, all still true on master:

- **The ring must be in `IORING_SETUP_R_DISABLED` state** to register a
  region with `IORING_MEM_REGION_REG_WAIT_ARG` (`-EINVAL` otherwise) —
  register at setup, then `io_uring_enable_rings()`. Rationale from the
  commit: "to avoid races with already running waiters. With that we
  should have stable constant values for ctx->cq_wait_{size,arg}".
  **[src: v6.13 register.c:612–614; commit d617b3147d54]**
- **One region per ring, permanent.** A second registration returns
  `-EBUSY`; there is no unregister opcode. "Wait regions are fixed for
  the lifetime of the ring." **[src: register.c:594–595; commit
  aa00f67adc2c]**
- No feature bit exists for any of this — detection is the register call
  (or the enter) returning `-EINVAL` on older kernels. liburing's
  `test/reg-wait.c` verifies that an unsupported
  `io_uring_submit_and_wait_reg` fails without flushing pending SQEs.
  **[src: v6.13 uapi FEAT list stops at `IORING_FEAT_MIN_TIMEOUT`
  (1<<15); liburing test_unsupported_does_not_flush]**

**The per-wait argument lives inside the region** as an array of 64-byte
entries:

```c
enum { IORING_REG_WAIT_TS = (1U << 0), };
struct io_uring_reg_wait {
	struct __kernel_timespec	ts;
	__u32				min_wait_usec;
	__u32				flags;
	__u64				sigmask;
	__u32				sigmask_sz;
	__u32				pad[3];
	__u64				pad2[2];
};
```

The timeout is *embedded* (no second pointer chase like
`getevents_arg.ts`); the sigmask stays a pointer "both for compatability
reasons, but also because there doesn't seem to be a lot of high frequency
waits scenarios that involve setting and resetting the signal mask for
each wait" **[commit aa00f67adc2c]**. Userspace may rewrite any entry
between waits, or keep several entries with different settings. **[src:
v6.13 uapi:873–892; commit]**

**How an enter references it: a byte offset, not an index.**
`io_uring_enter(fd, to_submit, min_complete, IORING_ENTER_GETEVENTS |
IORING_ENTER_EXT_ARG | IORING_ENTER_EXT_ARG_REG, (void *)offset,
sizeof(struct io_uring_reg_wait))` — the `argp` pointer argument is
reinterpreted as an offset into the region, and `argsz` must equal 64.
The original index-based addressing was changed to offsets in the rework
("The user _must_ align all offsets / pointers to the native word size");
liburing's `io_uring_submit_and_wait_reg(ring, cqe, wait_nr, reg_index)`
hides this with `offset = reg_index * sizeof(struct io_uring_reg_wait)`.
**[src: v6.13 io_uring.c:3221–3237; liburing queue.c:384–404; commit
d617b3147d54]** The kernel side, in full:

```c
static struct io_uring_reg_wait *io_get_ext_arg_reg(struct io_ring_ctx *ctx,
			const struct io_uring_getevents_arg __user *uarg)
{
	unsigned long size = sizeof(struct io_uring_reg_wait);
	unsigned long offset = (uintptr_t)uarg;
	unsigned long end;

	if (unlikely(offset % sizeof(long)))
		return ERR_PTR(-EFAULT);
	/* also protects from NULL ->cq_wait_arg as the size would be 0 */
	if (unlikely(check_add_overflow(offset, size, &end) ||
		     end > ctx->cq_wait_size))
		return ERR_PTR(-EFAULT);
	return ctx->cq_wait_arg + offset;
}
```

and the consuming branch of `io_get_ext_arg()` reads
`min_wait_usec`/`sigmask`/`sigmask_sz`/`ts` straight out of that mapping
with `READ_ONCE` — no `copy_from_user`, no `get_timespec64`. `w->flags`
may only contain `IORING_REG_WAIT_TS`. **[src: v6.13 io_uring.c:3270–3291]**

Details that would bite an implementation:

- `IORING_ENTER_EXT_ARG_REG` without `IORING_ENTER_EXT_ARG` is *silently
  ignored* — `io_get_ext_arg()` checks EXT_ARG first and treats argp as a
  plain sigmask pointer. Both flags must be set. **[src: io_get_ext_arg
  order of checks, v6.13 io_uring.c:3265–3270]**
- IOPOLL rings reject EXT_ARG_REG (`io_validate_ext_arg` returns
  `-EINVAL`). **[src: v6.13 io_uring.c:3239–3253]**
- `min_wait_usec` in the reg_wait entry feeds exactly the same
  `ext_arg->min_time` as the copied path — the full 6.12 two-stage
  min-timeout wait works through regions, as does
  `IORING_ENTER_ABS_TIMER` (applied in `io_cqring_wait` from the enter
  flags, independent of where the timespec came from). liburing's
  `examples/reg-wait.c` demonstrates a min_wait entry. **[src: v6.13
  io_uring.c:3281, 2543–2547; liburing examples/reg-wait.c]**
- v6.17 adds `array_index_nospec()` hardening to `io_get_ext_arg_reg`;
  otherwise the function, `io_register_mem_region`, and the uapi structs
  are identical from v6.13 through master (master refactors region
  creation internals only). **[src: diff v6.13/v6.17/master]**

## 2. What it saves — and what a no-EXT_ARG enter never paid

The three enter shapes, from `io_get_ext_arg()` at v6.13 **[src:
io_uring.c:3255–3320]**:

| enter shape | per-enter argument work in the kernel |
|---|---|
| no `EXT_ARG` (zl4 today: `submit_and_wait(1)`, argp = NULL) | `ext_arg->sig = argp`. Nothing else — no copy, no validation; NULL sig also skips `set_user_sigmask` in `io_cqring_wait`. |
| `EXT_ARG` (what ADR-0019's rig used) | 24-byte `struct io_uring_getevents_arg` read — on 64-bit, one `user_access_begin` + four `unsafe_get_user`s (Jens micro-optimized this same cycle); plus `get_timespec64()` (a 16-byte `copy_from_user` + validity check) whenever `arg.ts` is set; plus `set_user_sigmask` if sigmask passed. |
| `EXT_ARG \| EXT_ARG_REG` | offset bounds check + `READ_ONCE` loads from the pinned region. |

So the entire delta between row 2 and row 3 is roughly one 24-byte uaccess
block and one 16-byte timespec copy+validate per enter — the commit
message's own accounting: "without needing to copy both struct
io_uring_getevents_arg (24b) and struct __kernel_timeout (16b) for each
invocation" **[commit aa00f67adc2c]**. Jens's measurement of that delta:
"In network performance testing with zero-copy, this reduced the time
spent waiting on the TX side from 3.12% to 0.3% and the RX side from 4.4%
to 0.3%" **[commit]** — note this is the share of *the wait-entry path
itself* in a rig that passed a timespec on every enter at very high enter
rates, i.e. precisely the population ADR-0019 measured on zl4 and found
already free (removing 95% of enters entirely moved CPU/request by
<0.5%). The liburing man page makes the same scope statement: "has less
overhead then other wait methods, as no copying of data is needed"
**[man: io_uring_submit_and_wait_reg.3]** — copying is the *only* thing
it removes. Row 1 does no copying to begin with.

## 3. History and current userspace API

Timeline, all inside the 6.13 merge window (v6.13 released 2025-01-19):

| date (authored) | commit | what |
|---|---|---|
| 2024-10-22 | `aa00f67adc2c` (Jens Axboe) | "add support for fixed wait regions" — `IORING_REGISTER_CQWAIT_REG` (opcode 34), index-addressed, ≤ PAGE_SIZE of entries |
| 2024-11-15 | `83e041522eb9` (Pavel Begunkov) | "temporarily disable registered waits" — "it'll be replaced with a more generic feature" |
| 2024-11-15 | `93238e661855` (Pavel) | "add memory region registration" — `IORING_REGISTER_MEM_REGION` takes opcode 34 |
| 2024-11-15 | `d617b3147d54` (Pavel) | "restore back registered wait arguments" — `IORING_MEM_REGION_REG_WAIT_ARG`, byte offsets, R_DISABLED requirement |

`v6.13-rc1` and every later tag carry only the region form. **[src +
commit; lore links in each commit's `Link:` tag, e.g.
lore.kernel.org/r/81822c1b4ffbe8ad391b4f9ad1564def0d26d990.1731689588.git.asml.silence@gmail.com]**

liburing (a 2.9-era feature per its CHANGELOG "Add support for registered
waits") tracked the same churn:

- `io_uring_setup_reg_wait()` — named in the original commit message — no
  longer exists anywhere in liburing master. **[src: grep of master]**
- `io_uring_register_wait_reg(ring, reg, nr)` survives as a **stub that
  unconditionally returns `-EINVAL`** (`__maybe_unused` on every
  parameter), despite still having a man page dated January 2025 that
  describes it as working. Do not use it; the man page is stale. **[src:
  liburing register.c:506–510; man/io_uring_register_wait_reg.3]**
- The real flow is: allocate page-aligned memory →
  `io_uring_register_region(ring, &mr)` with
  `IORING_MEM_REGION_REG_WAIT_ARG` on an R_DISABLED ring →
  `io_uring_enable_rings()` → fill `struct io_uring_reg_wait` entries →
  `io_uring_submit_and_wait_reg(ring, cqe, wait_nr, reg_index)`.
  `test/reg-wait.c` additionally probes offset alignment (-EFAULT on
  unaligned), out-of-bounds offsets, and bad `flags` in the entry.
  **[src: examples/reg-wait.c, test/reg-wait.c;
  man/io_uring_register_region.3 "Available since kernel 6.13"]**

## 4. NAPI static tracking: the shipped uAPI (v6.13)

6.13 extends `struct io_uring_napi` in place — the two new fields overlay
bytes that 6.8–6.12 required to be zero:

```c
enum io_uring_napi_op {
	/* register/ungister backward compatible opcode */
	IO_URING_NAPI_REGISTER_OP = 0,
	/* opcodes to update napi_list when static tracking is used */
	IO_URING_NAPI_STATIC_ADD_ID = 1,
	IO_URING_NAPI_STATIC_DEL_ID = 2
};
enum io_uring_napi_tracking_strategy {
	/* value must be 0 for backward compatibility */
	IO_URING_NAPI_TRACKING_DYNAMIC = 0,
	IO_URING_NAPI_TRACKING_STATIC = 1,
	IO_URING_NAPI_TRACKING_INACTIVE = 255
};
struct io_uring_napi {
	__u32	busy_poll_to;
	__u8	prefer_busy_poll;
	__u8	opcode;      /* was pad[0] */
	__u8	pad[2];
	__u32	op_param;    /* was low half of resv */
	__u32	resv;
};
```

**[src: v6.13 uapi:817–851; commit 6bf90bd8c58a (Olivier Langlois,
authored 2024-10-13, merged for 6.13): "allows the user to manually manage
the napi ids list for busy polling, and eliminate the overhead of
dynamically updating the list from the fast path"; lore
r/96943de14968c35a5c599352259ad98f3c0770ba.1728828877.git.olivier@trillion01.com]**

Registration op semantics (`io_register_napi`, v6.13 napi.c:291–324)
**[src]**:

- Every `IORING_REGISTER_NAPI` call first copies the struct in, requires
  `pad`/`resv` zero, and **writes the ring's previous settings back into
  the user struct** (busy_poll_to, prefer, and now the tracking mode in
  `op_param`) — the quirk zl4's read-back test (`src/sys.zig:881`) already
  pins. *(Line reference corrected 2026-09-04: #67's fd-targeted info
  logger moved the test three lines; 850 had already drifted before it.)*
- `opcode = IO_URING_NAPI_REGISTER_OP` (0): sets mode (`op_param` ∈
  {DYNAMIC, STATIC}, else `-EINVAL`), busy_poll_to, prefer — and **clears
  the existing id list** (`io_napi_free`) so a mode switch starts empty.
  Old-style 6.8 callers (opcode 0, op_param 0) get dynamic mode — full
  backward compatibility.
- `opcode = IO_URING_NAPI_STATIC_ADD_ID` (1): adds the single napi id in
  `op_param` to the ring's list. Requires the ring to already be in
  static mode (`-EINVAL` otherwise). One id per call; `-EEXIST` if
  present (which also refreshes nothing — static entries have no expiry);
  `-EINVAL` if the id is below `MIN_NAPI_ID`; multiple ids per ring is
  the intended use (the list is unbounded, kmalloc per entry).
- `opcode = IO_URING_NAPI_STATIC_DEL_ID` (2): removes one id; `-ENOENT`
  if absent.
- `IORING_UNREGISTER_NAPI`: zeroes busy_poll_to/prefer and sets mode
  INACTIVE. In 6.13–6.17 it does **not** free the id list — a 2026 fix
  ([`b8c2e9e27636`](https://github.com/torvalds/linux/commit/b8c2e9e27636),
  "Fixes: 6bf90bd8c58a") notes "an unregistered ring can still observe
  stale entries and run an unexpected busy poll pass" and makes
  unregister free the entries; it also closes a race where a concurrent
  dynamic add could repopulate the list during a mode switch. **[src +
  commit]**
- `busy_poll_to` and `prefer_busy_poll` behave identically in both modes:
  both strategies call the same
  `napi_busy_loop_rcu(e->napi_id, loop_end, loop_end_arg,
  ctx->napi_prefer_busy_poll, BUSY_POLL_BUDGET)` per listed id, under the
  same wait-timeout-capped budget (`__io_napi_busy_loop` clamps
  `napi_busy_poll_dt` to the remaining wait timeout). **[src: v6.13
  napi.c:163–202, 357–371]**
- SQPOLL rings busy-poll from the sq thread (`io_napi_sqpoll_busy_poll`)
  in either mode; the wait-path loop is skipped for SQPOLL. IOPOLL rings
  reject REGISTER_NAPI outright. **[src: napi.c:300, 359–360, 379–394]**

## 5. What dynamic mode runs that static mode skips

**Per operation (the fast path).** `io_napi_add(req)` is called from two
places in v6.13 `poll.c`: `__io_arm_poll_handler()` (line 612 — every
request that goes through poll arming) and `io_poll_check_events()` (line
308 — the multishot poll path, i.e. **every re-trigger of a multishot
recv runs it again**). The inline gate and the work behind it:

```c
static inline void io_napi_add(struct io_kiocb *req)
{
	struct io_ring_ctx *ctx = req->ctx;
	struct socket *sock;

	if (READ_ONCE(ctx->napi_track_mode) != IO_URING_NAPI_TRACKING_DYNAMIC)
		return;
	sock = sock_from_file(req->file);
	if (sock && sock->sk)
		__io_napi_add_id(ctx, READ_ONCE(sock->sk->sk_napi_id));
}
```

In static mode that is the whole cost: one `READ_ONCE` + compare. In
dynamic mode, `__io_napi_add_id()` then does an RCU hash-bucket walk
(`hash_min` over a 16-bucket table in `io_ring_ctx`), and on the common
hit path executes `WRITE_ONCE(e->timeout, jiffies + NAPI_TIMEOUT)` —
i.e. **a shared-cacheline store per poll event** — returning `-EEXIST`.
First sight of an id takes `kmalloc(GFP_NOWAIT)` + `spin_lock(&ctx->napi_lock)`
+ RCU list insert. **[src: v6.13 napi.h:42–53, napi.c:41–82]**

**Per busy-poll pass (the wait path).** Dynamic's loop checks
`time_after(jiffies, e->timeout)` per entry per iteration and, if
anything expired (`NAPI_TIMEOUT` = 60 s unseen), takes `ctx->napi_lock`
and walks the whole list to unlink stale entries
(`__io_napi_remove_stale`). Static's loop is the bare
`napi_busy_loop_rcu` calls: "never report stale entries" — no timestamp
reads, no spinlock, ever. **[src: napi.c:105–129, 163–192]**

Honest sizing **[inferred]**: per-event this is tens of nanoseconds
(hash walk + one store) against zl4's ~25 µs/request budget — invisible
in CPU/request. The structural differences are what could matter:
dynamic's timeout store is a write to shared ring state on every
completion event (cross-core traffic if poll wakes migrate), dynamic's
list content depends on traffic history (an id expires after 60 s idle
and is re-learned only on the next poll arm), and static's list is
deterministic — the polled queue set survives idle periods and doesn't
depend on which sockets happened to see events recently.

## 6. Obtaining ids, per-queue-ness, staleness

- **Source of ids:** `SO_INCOMING_NAPI_ID` getsockopt on a connected/
  accepted socket returns the `sk_napi_id` of the RX queue that delivered
  its packets — one id per NAPI instance, which for virtio-net (and
  typical multiqueue NICs) means per RX queue. zl4 already probed this on
  the fleet: nonzero ids 8193–8215 (issue #45 / the 2026-09-02 three-way
  doc's kernel A/B: 8215 on 6.12, 8193 on 7.1.8). **[src: net/core/dev.c
  `dev_get_valid_napi_id` usage; zl4 docs/research/2026-09-02-threeway…md]**
- **Why 8193+:** ids are allocated monotonically from
  `static unsigned int napi_gen_id = NR_CPUS`, with
  `MIN_NAPI_ID = NR_CPUS + 1` ("0..NR_CPUS range is reserved for
  sender_cpu use"). A first-boot virtio-net with 24 queues on a
  `CONFIG_NR_CPUS=8192` distro kernel gets 8193…8216. **[src: v6.13
  dev.c:180, 6587–6605; include/net/busy_poll.h:25; the 8192 config value
  is [inferred] from the observed ids, not read from the fleet's config]**
- **Id lifetime:** an id belongs to a `napi_struct`, hashed in
  `napi_hash_add` on enable and unhashed on disable. Queue-count changes
  (`ethtool -L`), driver reload, or an XDP attach that reinitializes
  queues destroy and recreate NAPI instances; the generation counter never
  reuses a live id, so recreated queues get **new** ids. 6.13 added
  persistent per-queue config (`napi_restore_config` reuses
  `n->config->napi_id` across disable/enable "if a NAPI ID might be
  stored in the config"), so on 6.13+ a plain down/up can keep ids —
  but a queue-count change reallocates the config array and re-generates.
  On 6.12 every disable/enable cycle produced fresh ids. **[src: v6.13
  dev.c:6727–6745; commit history of napi_config is not fully traced —
  see "Could not verify"]**
- **A stale id in the static list is a silent no-op.** `__napi_busy_loop`
  starts with `napi = napi_by_id(napi_id); if (!napi) return;` — no
  error, no CQE, no removal from the io_uring list. The application owns
  detecting the change (e.g. re-probing `SO_INCOMING_NAPI_ID` on new
  connections and diffing against what it registered) and issuing
  `STATIC_DEL_ID`/`STATIC_ADD_ID`. **[src: v6.13 dev.c:6436–6438]**
- **Downlevel detection is clean:** on a 6.8–6.12 kernel, a 6.13-layout
  struct with `opcode = 1` lands in the old `pad[0]`, and `op_param != 0`
  lands in the old `resv` — both checked for zero → `-EINVAL`, never a
  misinterpretation. Pre-6.8 kernels return `-EINVAL` for the opcode
  itself; `CONFIG_NET_RX_BUSY_POLL=n` builds return `-EOPNOTSUPP`.
  **[src: v6.12 napi.c io_register_napi pad checks; v6.13 napi.h stubs]**

## 7. Version availability

| kernel | wait regions | NAPI static tracking |
|---|---|---|
| 6.12 mainline / linux-6.12.y @ 6.12.108 (rental fleet) | absent | absent (dynamic-only, `napi_enabled` bool) |
| v6.13 | shipped (region form only) | shipped |
| v6.17 (CI) | identical uapi; `array_index_nospec` added | identical (only `napi_id_valid()` rename in net core) |
| 7.1.8 (rental fleet) | present (uapi unchanged since 6.13) | present |
| master (2026-09) | identical uapi; internal region refactors | identical uapi; behavior fixes below |

Post-6.13 NAPI behavior changes, both 2026 and both `Fixes:`-tagged
(may reach stable trees):
[`df8599ee18c0`](https://github.com/torvalds/linux/commit/df8599ee18c0)
caps `busy_poll_to` at 10 msec at registration time (zl4's 200 µs is
unaffected), and `b8c2e9e27636` makes unregister actually clear tracked
entries (§4). Neither changes the struct or the opcodes. **[commit +
src: v6.17-vs-master diff of napi.c]**

## What this means for zl4

**(a) Wait regions: paper rejection — no rig, no branch.** The chain is
short and every link is source-verified above:

1. zl4's enter is `submit_and_wait(1)` with NULL argp and no
   `IORING_ENTER_EXT_ARG` (`src/worker.zig:623`; the tick is a
   permanently-armed `IORING_OP_TIMEOUT`, not a wait timeout). That path
   pays none of the costs wait regions remove (§2, row 1). Adopting
   regions on the current design would change measured work by zero
   instructions on the wait side while adding a setup-time constraint
   (`IORING_SETUP_R_DISABLED` at ring creation) and a pinned page per
   worker.
2. The only way regions become relevant is if zl4 first moves to an
   EXT_ARG-shaped wait — a per-enter timespec and/or min_wait. ADR-0019
   measured exactly that shape and rejected it on its own merits: a 19x
   enter cut bought 0% CPU, because enter overhead is already low single
   digits of nothing. Wait regions save a ~40-byte copy *within* each of
   those already-free enters — a second-order optimization on a
   first-order rejection.
3. Therefore the Track C table entry can be closed with this doc as the
   citation: **rejected on paper; reopening conditions are ADR-0019's
   (a kernel profile showing enter-path overhead grown to real single
   digits) plus an adopted ext_arg wait shape** — both must hold before a
   region experiment is coherent. If that day comes, the mechanics are
   §1/§3: R_DISABLED at setup, one page-aligned region, liburing-style
   offset addressing, and note liburing's own `io_uring_register_wait_reg`
   is a dead stub.

The one non-obvious dividend from this research: the API the Track C
table named (`IORING_REGISTER_CQWAIT_REG`) never existed in a released
kernel. Worth fixing the table's spelling to
`IORING_REGISTER_MEM_REGION` + `IORING_ENTER_EXT_ARG_REG` so a future
grep against kernel headers doesn't conclude the feature vanished.

**(b) Static NAPI tracking: a coherent, cheap experiment — but be honest
about what it can show.** Framing that matches the source:

- It is *not* a new mitigation. The busy-poll loop that halved the
  past-knee p99 in the 2026-09-02 Linode rental data (napi@200us: 50 ms vs
  stock 112 ms at +7% throughput, `load200.log`, virtio-net — the #45
  loopback CI runs never tested napi; issue #45, H1 loss+RTO) is byte-for-byte
  the same loop in static mode. Static changes who maintains the id list,
  not what polling does.
- The measurable deltas are: (1) removal of the per-poll-event dynamic
  bookkeeping — a hash walk plus a shared-cacheline timeout store on
  *every multishot recv trigger* (§5), plus the busy-loop stale
  scan/spinlock; and (2) determinism — dynamic's list is
  traffic-dependent (60 s expiry, re-learned on next poll arm), static's
  is fixed. Expectation to commit before running, in ADR-0019 style: the
  CPU/request delta is predicted *small* (the skipped work is nanoseconds
  against a ~tens-of-µs request); the experiment's real value is
  (i) verifying the tail benefit is identical (it should be — same loop),
  which upgrades the H1 mitigation from "dynamic tracking happened to
  have the right sockets learned" to "polls exactly the fleet's 1–2 RX
  queues by construction", and (ii) Track C hygiene: an always-on
  static configuration has no warm-up and no expiry cliff, so
  `napi_busy_poll 200us` as a default ships with one less
  behavior-depends-on-traffic caveat.
- Implementation surface is small and zl4-owned (liburing offers nothing,
  §4 headline 4): extend `sys.zig`'s `io_uring_napi` to the 6.13 layout
  (`opcode`/`op_param`), keep the existing `registerNapi` as
  `REGISTER_OP` with `op_param = STATIC`, add one-id add/del wrappers,
  and probe ids via the already-proven `SO_INCOMING_NAPI_ID` (per
  accepted connection or once per listener at startup; fleet ids
  8193–8215). Handle `-EEXIST` as success. A stale id after queue
  reconfig is a silent no-op (§6) — for the proxy the pragmatic answer is
  to re-probe on accept and repair the list when the probed id is not one
  it registered.
- Fleet gate, verified: **6.12 rental boxes cannot run it** (not in
  6.12.y as of 6.12.108, and unlike bundles it was never backported);
  6.17 CI and the 7.1.8 box can. The experiment therefore also needs the
  same downlevel fallback zl4 already has — the 6.13 struct degrades to
  `-EINVAL` on 6.12 cleanly (§6), so ship static-when-available,
  dynamic otherwise.

## Could not verify

- **Presence of the two 2026 NAPI fixes (`df8599ee18c0` 10 ms cap,
  `b8c2e9e27636` unregister-clears) in the fleet's exact 7.1.8 build** —
  both are post-7.1-release commits with `Fixes:` tags; whether 7.1.8
  picked them up was not checked against a 7.1.y tree. Immaterial at
  200 µs and while zl4 never unregisters mid-flight.
- **The fleet's `CONFIG_NR_CPUS`** — 8192 is inferred from the observed
  id range (`MIN_NAPI_ID = NR_CPUS + 1` is source-verified; the config
  value is not).
- **The exact commit set that introduced persistent NAPI config**
  (`napi_restore_config`, Joe Damato et al., v6.13 net-next) — behavior
  read from v6.13 `dev.c` source; the per-driver adoption status (does
  virtio-net use `netif_queue_set_napi`/napi_config on the fleet
  kernels?) was not traced, so treat "ids survive down/up on 6.13+" as
  device-dependent.
- **Jens's 3.12%→0.3% rig** beyond what the commit message states (it
  was a zero-copy network test passing a timespec per enter); no lore
  cover letter with more detail was fetched.
- **Whether EXT_ARG_REG-without-EXT_ARG being silently ignored is
  intentional** — it falls out of the check order in `io_get_ext_arg()`;
  no commit message states it. Always set both flags.
- **liburing's stale pieces** (the pre-6.13 `io_uring_napi` in its header
  copy; the `io_uring_register_wait_reg.3` man page describing a stub) —
  checked at master on 2026-09-02; either may be fixed later.
