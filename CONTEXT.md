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

**Endpoint claim**:
A run's right, held before its first public bind, to a transport and port across every address in its network namespace; it coordinates zl4 runs only and fences nothing else.
_Avoid_: lock, lease, port ownership (for exclusion of other programs)
