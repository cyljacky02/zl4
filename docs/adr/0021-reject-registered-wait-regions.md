# Reject registered wait regions on paper: they optimise an enter path zl4 does not have

Kernel 6.13's registered wait regions let an application pre-register a pinned
memory region holding `struct io_uring_reg_wait` entries (timeout, sigmask,
`min_wait_usec`), so that `io_uring_enter(EXT_ARG | EXT_ARG_REG)` reads its
wait arguments from kernel-mapped memory instead of copying them from
userspace on every call. The shipped uAPI is `IORING_REGISTER_MEM_REGION` +
`IORING_MEM_REGION_REG_WAIT_ARG` — the `IORING_REGISTER_CQWAIT_REG` opcode
the Track C table named lived 24 days in the development tree and never
appeared in any release, not even an rc; the region form is stable from
v6.13 through current master. The full mechanism, source-verified at named
tags, is in
[docs/research/2026-09-02-wait-regions-and-napi-static-tracking.md](../research/2026-09-02-wait-regions-and-napi-static-tracking.md).

**Decision: rejected without a rig.** Two source-verified facts close it:

1. **Everything a wait region saves lives on the `IORING_ENTER_EXT_ARG`
   path**: one 24-byte `struct io_uring_getevents_arg` uaccess plus one
   16-byte `get_timespec64` copy-and-validate per enter. zl4 never takes
   that path. The blocking wait is `submit_and_wait(1)` in
   `waitForCompletions` (`src/worker.zig:1098-1104`), which enters with
   `argp = NULL` and no
   `EXT_ARG`; the kernel's non-EXT_ARG argument handling is, in its
   entirety, `ext_arg->sig = argp; return 0;`, and a NULL sig skips the
   sigmask work in `io_cqring_wait` too. The timeout that would live in a
   region entry is zl4's permanently armed `IORING_OP_TIMEOUT` tick
   (ADR-0019's retained design), not an enter argument. There is nothing
   to remove. *(Narrowed 2026-12-22, #183: this is the serving wait. A
   draining worker, and one that is asking again for what the ring refused,
   wait through `submitAndWaitUntil` with `EXT_ARG`; neither is a steady
   state, and the two facts here still decide.)* *(Line reference corrected 2026-11-01: `src/worker.zig:641`
   had drifted onto the evidence branch of `Worker.cancelByUserData`,
   pushed down mostly by the Issue 77 evidence instrumentation
   (2026-09-07/08); the loop's `submit_and_wait(1)` in `Worker.run` is at
   `:786`, unchanged.)* *(Line reference corrected 2026-12-21: `src/worker.zig:872-879`
   had drifted into `closeFor`'s doc comment and body; `waitForCompletions`,
   with its `submit_and_wait(1)` at `:1027`, is at `1024-1028`. Re-verified
   at the new lines.)*
2. **Even the enter category the copy belongs to is already measured
   free.** ADR-0019 cut 95% of zl4's wait enters — the whole syscall, not
   40 bytes of its argument handling — and CPU per request moved less
   than half a percent. Wait regions are a second-order optimisation on a
   path ADR-0019 rejected first-order.

Adopting them anyway would not be neutral: the region must be registered
while the ring is `IORING_SETUP_R_DISABLED` (a new ring-creation phase),
it is permanent for the ring's life with no unregister, it pins a page per
worker, and the feature is absent from the rental fleet's 6.12 boxes
(never backported to 6.12.y, unlike the recv/send bundle machinery).
liburing is no shortcut either: its `io_uring_register_wait_reg` helper is
a dead `-EINVAL` stub with a stale man page.

## What would reopen this

Both conditions together, not either alone: a kernel profile showing
enter-path overhead grown to real single digits of the budget (ADR-0019's
reopening bar — the 2026-08-31 profile shows the opposite), **and** zl4
having independently adopted an EXT_ARG wait shape (a per-enter timespec
or `min_wait`) on its own merits. Only then does a per-enter argument copy
exist to save. If that day comes, the research doc's §1 and §3 carry the
implementation mechanics: register at setup on the disabled ring, byte
offsets not indices with both `EXT_ARG` and `EXT_ARG_REG` set, and
`argsz = 64`.

**Revalidated 2026-11-01 (#99).** Under ADR-0027 the recommended kernel is 6.18.60+, and wait regions (6.13) exist there. Once the rig moves to it (#101), "absent from the rental fleet's 6.12 boxes" stops being a reason. The other reasons decide on their own, and the rejection stands on paper:
- it optimises an enter path that ADR-0019 measured as worth nothing;
- it needs a new ring-creation phase;
- it is permanent for the ring's life;
- it pins a page per worker.
