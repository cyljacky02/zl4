# Kernel support policy: floor 6.12, recommended kernel 6.18.60+, capability probes instead of `uname`

zl4 supports a kernel floor of **Linux 6.12** and recommends **6.18.y at or
above 6.18.60**. At startup it checks the kernel's io_uring capabilities, not
its version string.

Kernel features come in two kinds:
- **Core kernel features** are used unconditionally.
- **Optional kernel features** sit behind opt-in knobs. If one is enabled on a
  kernel that lacks it, zl4 refuses to start.

zl4 never falls back silently and never picks features by kernel version.

This replaces the README's old claim, "Linux 5.19+ (6.0+ recommended)". That
claim had three problems:
- The code actually needs 6.1.
- CI never booted 5.19 or 6.0; it only ever ran whatever kernel the runner
  happened to boot.
- The README's version table was wrong in four rows.

Terms are as defined in [`CONTEXT.md`](../../CONTEXT.md): Kernel floor,
Recommended kernel, Core kernel feature, Optional kernel feature. The evidence
is in
[`2026-11-01-kernel-floor-candidates.md`](../research/2026-11-01-kernel-floor-candidates.md)
(features and fixes per line) and
[`2026-11-01-kernel-support-matrix.md`](../research/2026-11-01-kernel-support-matrix.md)
(distributions, LTS end dates, io_uring availability, CI).

## Decision

1. **The kernel floor is Linux 6.12 (LTS).**
   - CI tests it at the line's latest stable sublevel: 6.12.115 at writing,
     pinned in the workflow and bumped by PR.
   - kernel.org maintains 6.12 to December 2028. CIP projects it to 2035.
   - 6.12 is the default kernel of every enterprise distribution supported past
     2030: RHEL/Alma/Rocky 10, Debian 13, SLES 16 and Oracle UEK 8. It is also
     the default on AL2023, Bottlerocket 1.33+, COS 125+, Flatcar Stable and
     Talos.
   - It is the NIC fleet's kernel. ADR-0023, ADR-0024 and ADR-0026 were
     measured there (6.12.88 and 6.12.113).
   - Of zl4's knobs, only `napi_tracking static` (6.13) is missing at 6.12.

2. **The recommended kernel is 6.18.y at or above 6.18.60.**
   - It is the only upstream LTS line with every zl4 feature.
   - It carries every io_uring fix zl4 exercises, including the October 2026
     batch:
     - `937d38dcacd6`: a lost retry wakeup on every poll-driven multishot;
     - `6e773b516150`: a 16-bit wrap that ends a bundle multishot;
     - `9c151648780d`: dynamic NAPI entries that never expired.
   - kernel.org maintains it to December 2028. It is the default on AL2023
     (since 2026-08-17), Bottlerocket 1.36/1.37, COS 133 and Talos.
   - Performance evidence is measured on it. Moving the NIC rig there is #101.
   - Features that landed after 6.18 are out of scope until the recommended
     kernel moves.

3. **Startup checks capabilities, not `uname`.**
   - Before any worker ring exists, a probe checks every core kernel feature.
     If one is missing, zl4 refuses to start and names the floor.
   - A kernel below the floor whose probes all pass still starts, and logs one
     "unsupported kernel" line.
   - Only major.minor is compared. Vendor kernels backport freely: RHEL 9
     reports 5.14 but has carried io_uring rebased to v6.2 since 9.3. A
     version gate would refuse it, and a sublevel says nothing about a vendor
     kernel.
   - Known issues by version go in the README. They are documented, not
     enforced.

4. **Core and optional kernel features.**
   - Every core kernel feature is available at the floor. Today they all
     landed by 6.1: multishot receive in 6.0, `DEFER_TASKRUN` and UDP
     send-with-address in 6.1.
   - Optional kernel features (`recv_bundle`, `napi_busy_poll`,
     `napi_tracking static`, zero-copy send) are opt-in. zl4 refuses at
     startup when one is enabled on a kernel that cannot provide it.
   - Every such check stays, even for features at or below the floor, because
     a kernel below the floor may start.

5. **No silent fallback and no kernel-dependent auto-selection.**
   - One configuration either behaves the same on every kernel that starts, or
     refuses to start.
   - Defaults follow measurement, not kernel availability. `napi_tracking`
     stays `dynamic`, because `static` needs 6.13.

6. **io_uring only.**
   - There is no epoll fallback (ADR-0001).
   - These environments block io_uring:
     - RHEL 9.3+ and 10 default `kernel.io_uring_disabled` to 2.
     - The default seccomp profiles of Docker ≥ 25, containerd ≥ 2.0, CRI-O
       and Podman.
     - Kubernetes with `seccompDefault` or Pod Security "Restricted".
     - GKE Autopilot.
   - There, zl4 refuses with an error that names the cause and the fix. The
     README documents deployment.
   - No seccomp profile file ships, because one would have to track each
     runtime's default.

7. **Two existing silent fallbacks stay for now.**
   - They are the basic-ring retry (`src/worker.zig:588-599`) and the
     `IORING_SEND_ZC_REPORT_USAGE` downgrade (`src/send_pipeline.zig:555-572`,
     `zl4_zc_unreported`). *(Line references corrected 2026-11-01: #99
     moved both after this ADR was written, with the `sqpoll` removal and
     the unreachable-at-the-floor comments. `src/worker.zig:442-452` had
     drifted to begin on the second line of the retry's new comment, inside
     its `catch`; `src/tcp.zig:1071-1089` had drifted to end on the
     `sys.debug` of `onSend`'s genuine-EINVAL branch. Re-verified at the new
     lines.)* *(Line reference corrected 2026-12-21: `src/worker.zig:460-471`
     had drifted onto a NAPI-registration comment in `Worker.init`; the
     retry, from `initRing`'s modern-flags setup through its `catch`, is at
     `549-560`. Re-verified at the new lines.)*
   - Both are unreachable at the floor, but both are tied to Issue 77
     evidence: ADR-0025's setup-attempt layout, and payoff-contract gate E3
     with the rig scripts that read it.
   - Each carries a comment saying so. #100 removes them under AGENTS.md's
     Issue 77 process.

8. **Supported means tested.**
   - test.yml runs the full suite on the floor and the recommended kernel, in
     VMs, beside the runner's own kernel.
   - A test may not skip a feature its lane's kernel has.
   - The measurement workflows (bench, bundle, burst, tail, zcrig) stay on the
     runner's kernel. They are rigs, not support statements.

## Considered options

- **Floor 7.0.** Rejected.
  - It is the only candidate the stock GitHub runners boot (`7.0.0-1017-azure`).
  - But it means Ubuntu's kernel alone: upstream 7.0.y ended at 7.0.14 on
    2026-06-27.
  - It would drop Debian 13, the RHEL 10 family, SLES 16 and the fleet.
- **Floor 6.18.** Rejected. No knob would be refused, but no enterprise
  distribution supported past 2030 ships it, and the fleet and the zero-copy
  evidence would fall below the floor.
- **Floor 6.1 or 6.6.** Rejected as the floor.
  - They reach further: Debian 12, Ubuntu 22.04/24.04 GA and SLES 15.
  - But they lack bundles and NAPI.
  - 6.1 also lacks the inline multishot retry cap (`76b367a2d831`), the
    fairness fix that stops one connection from monopolising a worker.
  - No environment zl4 uses boots 6.6.
  - With capability probes these kernels start anyway, marked unsupported.
- **Gate on `uname`.** Rejected. It refuses capable vendor kernels and cannot
  see backports.
- **An epoll fallback.** Rejected. It would be a second data path (ADR-0001).
- **Auto-select features by kernel.** Rejected. Behaviour would differ per
  kernel, combinations would go unmeasured, and bug reports would be harder to
  read.
- **Recommended = Ubuntu 26.04's 7.0.** Rejected for now; revisit once
  Ubuntu's 7.0 carries the October fixes.
  - It boots unmodified in CI and on Linode, has every feature, and is
    supported by Canonical to May 2031.
  - But upstream 7.0.y has ended, so fixes arrive only through Ubuntu SRUs.
  - 7.0.0-42.42 lacks `937d38dcacd6`, `6e773b516150` and `9c151648780d`. The
    first is on the core receive path.
- **Recommended = 7.2.y at or above 7.2.14 (Fedora).** Rejected.
  - It has every fix, but it is not an LTS line.
  - The research infers that 7.2 reworked `DEFER_TASKRUN`'s task_work path
    (ADR-0003), so its numbers need an A/B before they compare with any other
    kernel's.
- **The 7.1 io_uring BPF loop** (`io_uring_bpf_ops.loop_step`). Not pursued.
  - It lands after the recommended kernel.
  - It needs `CAP_BPF` and `CAP_PERFMON`.
  - ADR-0011 prices its ceiling for zl4 at about 2%.

## Consequences

- **The README's kernel section is rewritten (#99).** The old table was wrong:
  - multishot receive is 6.0, not 5.19;
  - `DEFER_TASKRUN` is 6.1;
  - UDP send-with-address on plain `IORING_OP_SEND` is 6.1; on 6.0 every
    reply fails with `-EINVAL`;
  - `IORING_REGISTER_NAPI` is 6.9, not 6.8.

  Dynamic NAPI entries also never expired before `9c151648780d` (6.12.115,
  6.18.60, 7.2.14). The bundle length write-back lasts through v7.0 and was
  removed in 7.1 (backported to 6.12.94, 6.18.36 and 7.0.13). The shadow head
  in `src/bufring.zig` is needed on every kernel.
- **`sqpoll`, `sqpoll_idle` and `share_wq` are removed (#99).** `SQPOLL`
  cannot be combined with `DEFER_TASKRUN`, so `sqpoll on` always dropped into
  the basic ring. `share_wq` was never applied.
- **Kernel-feature experiments up to 6.18 open as their own issues**, each with
  a precommitted plan. Incremental buffer consumption is #102. zcrx is
  hardware-gated, since virtio-net has no queue API, and is not opened.
  `IORING_SETUP_NO_SQARRAY` falls inside ADR-0011's ~2%.
- **Existing measurements stay as dated history on the kernels they ran on**:
  6.12.88 and 6.12.113 on the fleet, 6.17 and 7.0 on the runners, and 7.1.8
  once. None is reclassified.

**Recorded 2026-11-01.** The policy is decided. Its implementation is #99:
- B1: CI lanes;
- B2: the probe, errors and documentation;
- B3: knob removal.

This ADR is revalidated against the source when #99 lands.

**Amended 2026-11-02 (#128).** Optional kernel features are now decided where
the core ones are: once, by `kernel.check` (`src/kernel.zig`), on the main
thread, on the probe ring, before any worker ring exists. Until then each
worker refused `recv_bundle` and the NAPI knobs itself in `Worker.init`, after
the worker threads had started, so every worker logged the same refusal.
- The probe ring is set up with `kernel.ring_flags`, the flags every worker
  ring uses. Workers add only `IORING_SETUP_CQSIZE`.
- `recv_bundle` is decided by `IORING_FEAT_RECVSEND_BUNDLE` in the probe ring's
  setup. A kernel answers the same `features` word for every ring.
- `napi_busy_poll` and `napi_tracking` are decided by a trial
  `IORING_REGISTER_NAPI` on the probe ring, with the struct every worker
  registers. Its answer depends on the kernel's version and build
  (`CONFIG_NET_RX_BUSY_POLL`; static tracking needs 6.13) and on the process's
  policy, which the workers inherit. It does not depend on the ring's size or
  on the setup flags zl4 uses, as long as the ring's own creator registers.
  Closing the probe ring releases the registration
  (`docs/research/2026-11-02-optional-kernel-feature-probe.md`).
- Workers rely on the verdict and check no knob again. Each registers NAPI
  through the same function as the trial (`kernel.registerNapi`). That
  registration can still be refused, under a policy applied after the trial.
  Then that worker fails to start, as on any failed syscall in
  `Worker.init`, so no worker runs without the knob.
- §4, §5 and §7 hold. Every check stays, refusals still happen at startup, and
  nothing falls back. The basic-ring retry stays, and so does its refusal of
  `recv_bundle` on the fallback ring: that refuses to run the knob on a ring
  the verdict was not for, and checks no capability. #100 removes both.

**Amended 2026-12-26: one platform.** The owner decided on one operating system
and one kernel line, Debian 13 with Linux 7.3.y, at 7.3.11
([decisions](../agents/decisions.md)). For now this replaces points 1, 2 and 8
above:

- The kernel floor and the recommended kernel are both 7.3. It is the kernel
  that is tested; 6.12 and 6.18 no longer are.
- A multishot receive's limit (`optlen`, Linux 6.17) is a core kernel feature
  (ADR-0004), probed at the start like the others. Below 6.17 zl4 refuses to
  start. A kernel from 6.17 to 7.2 starts with the warning of point 3.
- What is there only for older kernels may go, each piece in a change of its
  own; what the Issue 77 process protects (point 7) by that process.
