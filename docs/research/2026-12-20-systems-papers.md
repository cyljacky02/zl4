# Six systems papers for a terminating Linux TCP/UDP proxy

2026-12-20 · Literature review only. **All six citations are published proceedings papers, not preprints.** Results below are the authors’ measurements. Each **Test** is a proposed comparison, not a run or a product recommendation.

The key distinction is **who owns the work**. Keeping transport and application work on one core can save more than changing the I/O API, but fixed ownership can leave one worker overloaded. Moving work is different from moving a live relay: the latter has two sockets, buffered bytes and shutdown state. None of these papers demonstrates a live upgrade of that whole relay plus UDP associations.

## I/O and data placement

**Minhu Wang, Mingwei Xu and Jianping Wu, [Demystifying the Performance of Kernel-Bypass TCP Stacks](https://doi.org/10.1145/3828523.3857105), [ACM SIGOPS ATC, November 2026](https://atc.sigops.org/2026/schedule.html).** In a [fixed-order ablation, §§2–3, 4.4](https://www.minhu.wang/papers/demystifying-kernel-bypass-tcp.pdf), the authors reproduced eleven user-stack optimizations in kernel TCP. For small Masstree RPCs (50:50 GET/SET), core-local flow processing closed **28.13%** of the original cycles/request gap; batching via `io_uring` closed **5.63%**. These are incremental shares, not standalone speedups. Order matters; the lossless setup did not cover bulk transfers or connection churn.

**Test:** Compare four combinations of worker ownership (fixed or shared) and I/O (readiness or batched completion) at equal CPU budgets. Compare cycles per relayed request and p99 for persistent and reconnecting clients separately.

**Shinichi Awamoto and Michio Honda, [Opening Up Kernel-Bypass TCP Stacks](https://www.usenix.org/conference/atc25/presentation/awamoto), USENIX ATC 2025.** The authors [ported one minimal in-memory HTTP server to six native APIs](https://www.usenix.org/system/files/atc25-awamoto.pdf) (§§3–7), including Linux `epoll`, run-to-completion IX and split stack/application threads in TAS. IX led concurrent-request throughput, but its p99 advantage over Demikernel reversed above 400 connections. This was a persistent-connection endpoint, not a relay; TAS needed two cores even in the minimum-core comparison.

**Test:** Sweep active connection count at fixed offered load for small exchanges alongside bulk streams. Compare the p99 crossover and goodput of single-worker versus split-stage service, charging every core.

## Scheduling and isolation

**Kang Hu et al., [SBB: Eliminating Centralized Bottlenecks in Userspace Network Runtime](https://www.usenix.org/conference/osdi26/presentation/hu-kang), OSDI 2026.** [SBB (§§4.5–6)](https://www.usenix.org/system/files/osdi26-hu-kang.pdf) distinguishes bursts from persistent overload by counting consecutive rounds above a receive threshold. Idle workers steal pending requests during bursts but redirect an entire flow under sustained skew. Basic stealing hurt light-load tail latency. Tests included bimodal synthetic requests and RocksDB GET/SCAN; the DPDK prototype needed kernel changes and lacked TCP congestion control.

**Test:** Replay a brief UDP burst and then a sustained hot set at the same peak rate. Compare static ownership with reassignment of whole associations after sustained overload; count ownership changes, misrouted replies and p99 queue delay.

**Jeremy Carin et al., [PeeR: First-Class Scheduling for Latency-Critical eBPF Applications](https://www.usenix.org/conference/osdi26/presentation/carin), OSDI 2026.** [§§7–8, Figs. 9–11](https://www.usenix.org/system/files/osdi26-carin.pdf) describe budget checks at helper calls, resumption on per-CPU kernel threads and aggregate CPU control via `sched_ext`. Preemption improved short-request latency across tested loads in a UDP echo server simulating TPC-C service times. This was modified Linux 6.16, not a database run or a stock socket loop; long requests can pay a tail penalty.

**Test:** Compare unbounded draining with a time budget per ready listener. Mix sparse UDP queries with sustained traffic on another listener and a colocated CPU job; track query p99, busy-listener drops and the job’s CPU share.

## Connection ownership across a handoff

**Shuo Li et al., [Remote TCP Connection Offload and Applications](https://www.usenix.org/conference/nsdi26/presentation/li-shuo), NSDI 2026.** [XO (§§4.1–4.3, 6.2–6.3)](https://www.usenix.org/system/files/nsdi26-li-shuo.pdf) blocks ingress, transfers Linux `TCP_REPAIR` state to a cooperating backend, then redirects ingress after readiness confirmation. Tests included nginx and Ceph; XO beat the Ceph gateway for objects ≥256 KiB across tested popularity distributions. An opaque byte stream lacks the L7 request boundary; pipelined arrivals can be dropped during transfer.

**Test:** Compare handoff at idle versus mid-stream while both endpoints transmit numbered records. Delay readiness confirmation; check byte continuity in each direction, resets and the longest delivery gap.

**Haoyu Gu, Ali José Mashtizadeh and Bernard Wong, [HA/TCP: A Reliable and Scalable Framework for TCP Network Functions](https://www.usenix.org/conference/nsdi25/presentation/gu), NSDI 2025.** [§§3.1, 4, 5.2, 5.6](https://www.usenix.org/system/files/nsdi25-gu.pdf) describe replicating incoming traffic and nondeterministic TCP state before processing. The SOCKS5 test fetched 1 MiB files over 16 persistent connections and replicated the client-facing leg. The separate **38 µs** migration measurement covered TCP/IP state between replicas, not application migration or failure detection. The prototype used FreeBSD/F-Stack, not Linux sockets.

**Test:** Compare draining with planned takeover while one leg has half-closed and the reverse direction still has queued bytes. Verify exact payloads and EOF order at both endpoints; time the client-visible pause separately from the ownership switch.
