# zl4

An L4 reverse proxy for Linux that terminates TCP and forwards UDP, driving io_uring directly from shared-nothing worker threads.

## Language

**Kernel floor**:
The oldest Linux kernel release on which zl4 is tested and supported.
_Avoid_: minimum kernel, practical floor, backport (for running on older kernels)

**Recommended kernel**:
The Linux kernel release on which every zl4 feature is available and on which zl4's performance evidence is measured.
_Avoid_: target kernel, best kernel

**Core kernel feature**:
A kernel capability zl4 always uses. Every one is available at the Kernel floor.
_Avoid_: core feature, required feature, baseline feature

**Optional kernel feature**:
A kernel capability zl4 uses only when a configuration knob enables it.
_Avoid_: optional feature, gated feature, fallback

**Cell**:
A set of listeners the operator allows to interfere with each other, with what they ask for: protected work, flow limits, an overload outcome, a recovery policy and a service objective.
_Avoid_: service class, pool, TCP/UDP class

**Enforced cell**:
A cell with `guarantee enforced`, whose budgets bind at the flow, listener, cell and worker reserve, inside the envelope the plan states and outside which it refuses.
_Avoid_: guaranteed cell, hard isolation (separate processes are that)

**Implicit cell**:
The cell named `default` that holds every listener without a `cell` directive, with zl4's behaviour from before cells existed.
_Avoid_: default pool, global cell

**Reuse distance**:
How long a UDP source port must have been silent, in both directions, before it carries another flow; `udp_reuse_after`.
_Avoid_: quarantine, TIME_WAIT, port timeout

**Resting port**:
The source port of an ended UDP flow, its socket still held, until it has been silent for the reuse distance.
_Avoid_: retiring binding (which still owes a completion), closed port, idle session

**Resource receipt**:
What a start actually acquired, as distinct from what the configuration requested and what the plan estimated.
_Avoid_: capacity, entitlement

**Recovery reservation**:
What one worker holds so that one UDP binding replacement can be made whatever else is short: a session slot, a guarded socket with its own source port per address family, submission entries and any flow credit. Only a build that moves flows has any.
_Avoid_: spare, standby session, failover slot

**Endpoint claim**:
A run's right, held before its first public bind, to a transport and port across every address in its network namespace; it coordinates zl4 runs only and fences nothing else.
_Avoid_: lock, lease, port ownership (for exclusion of other programs)
