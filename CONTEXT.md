# zl4

An L4 reverse proxy for Linux that terminates TCP and forwards UDP, driving io_uring directly from shared-nothing worker threads.

## Language

**Kernel floor**:
The oldest Linux kernel release on which zl4 is tested and supported.
_Avoid_: minimum kernel, practical floor, backport (for running on older kernels)

**Recommended kernel**:
The Linux kernel release on which every zl4 feature is available and on which zl4's performance evidence is measured. Since 2026-12-26 it and the Kernel floor are the same line, 7.3 (ADR-0027).
_Avoid_: target kernel, best kernel

**Core kernel feature**:
A kernel capability zl4 always uses. Every one is available at the Kernel floor.
_Avoid_: core feature, required feature, baseline feature

**Optional kernel feature**:
A kernel capability zl4 uses only when a configuration knob enables it.
_Avoid_: optional feature, gated feature, fallback

**Reuse distance**:
How long a UDP source port must have been silent, in both directions, before it carries another flow; `udp_reuse_after`.
_Avoid_: quarantine, TIME_WAIT, port timeout

**Resting port**:
The source port of an ended UDP flow, its socket still held, until it has been silent for the reuse distance.
_Avoid_: retiring binding (which still owes a completion), closed port, idle session

**Resource receipt**:
What a start actually acquired, as distinct from what the configuration requested and what the plan estimated.
_Avoid_: capacity, entitlement

**Source-port limit**:
The most source ports a UDP listener may use or keep, in total over all workers, resting ports included; `max_source_ports`.
_Avoid_: flow limit, session limit, per-worker quota

**Check slot**:
The one TCP socket per address family that health checks hold from the start to the stop, for when no other descriptor or source port is to be had.
_Avoid_: probe connection, reserved port, spare socket

**Endpoint claim**:
A run's right, held before its first public bind, to a transport and port across every address in its network namespace; it coordinates zl4 runs only and fences nothing else.
_Avoid_: lock, lease, port ownership (for exclusion of other programs)
