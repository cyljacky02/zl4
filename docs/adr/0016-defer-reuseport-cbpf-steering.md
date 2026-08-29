# Defer `SO_ATTACH_REUSEPORT_CBPF` steering until listener creation is ordered

A classic BPF program returning `raw_smp_processor_id()` makes the kernel hand each connection to the worker already running on the CPU that took the interrupt.

**Deliberately not implemented.** It is only correct if socket *i* in the reuseport group belongs to the worker pinned to CPU *i*, and workers currently create their listeners in parallel, so join order is nondeterministic. Doing it properly means creating listener descriptors on the main thread in worker order and handing them down — a real refactor, for a benefit that cannot be measured on one core.

**Precondition for revisiting.** Ordered listener creation, plus a multi-core box to measure on (the same one ADR-0002 is waiting for).

**Revalidated 2026-08-28.** Confirmed on both the absence and the blocker. No `SO_ATTACH_REUSEPORT_CBPF` anywhere in the tree. The nondeterminism is real: each worker calls `sys.makeListener` from its own `Worker.init` on its own thread (`src/worker.zig:216-228`), so group join order is whatever the scheduler produces, and nothing records which group slot a worker took. The refactor described is still the right shape — note it would need to move listener creation out of `Worker.init`, which ADR-0003 deliberately put on the worker thread for NUMA first-touch; descriptors are cheap to hand down, so the two constraints do not actually conflict, but the ordering change touches startup either way.

Also worth pairing with this when the multi-core box appears: `IORING_REGISTER_NAPI` busy-poll (worth 10-30us on a real NIC, nothing on loopback) and NIC/IRQ locality tuning — RSS queues equal to worker count, IRQ affinity, XPS. Those need no code and are the largest free win on real hardware.

**Still deferred, but the case for it strengthened, 2026-08-29.** Half the precondition is now met: the multi-core box happened, and ADR-0002's scaling loss was measured and attributed. It is *not* state shared between zl4's workers — splitting the process into one worker each changes throughput by −2.3% at four workers and +3.5% at eight, inside the noise. What does move the number is the listening port: four processes on four ports beat four processes in one reuseport group by 11.3%, with no overlap between the two sets of runs.

That is the closest thing to direct evidence this decision has had, and it is suggestive rather than sufficient, for two reasons. The `ports` case removes the reuseport group *and* gives each load generator its own dedicated worker, and an attempt to separate those two (`scatter` in `bench/shared.sh`) was confounded by its own generator process structure. CBPF steering acts within a group and cannot remove one, so it can only recover the locality half — and which half the 11.3% belongs to is exactly what is not yet known.

The second reason is more fundamental: loopback has no interrupt, so `raw_smp_processor_id()` steering is not the mechanism being exercised here at all. A loopback result can motivate the refactor; only a real NIC can validate it. Ordered listener creation remains unbuilt, and remains the other half of the precondition.
