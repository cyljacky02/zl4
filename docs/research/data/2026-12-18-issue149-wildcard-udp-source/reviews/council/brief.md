# Council brief: Issue 149, a wildcard UDP listener answers from the wrong address

You are one of several independent panelists. You see only this brief. Other
panelists are answering the same questions in parallel; do not look for or
read their reports. Form your own view from the repository, primary sources
(kernel source, man pages, RFCs, what other proxies and DNS servers do) and
experiments.

## The problem

zl4 is an L4 reverse proxy for Linux in Zig that drives io_uring directly
from shared-nothing worker threads (`CONTEXT.md`, `README.md`,
`docs/adr/`). It forwards UDP with per-flow sessions (`src/udp.zig`).

GitHub issue `cyljacky02/zl4#149` (read it: `gh issue view 149 --repo
cyljacky02/zl4 --json title,body,comments`):

- Replies to a UDP client are sent on the listening socket. When that socket
  is bound to `0.0.0.0` or `[::]`, the kernel picks the reply's source
  address from the route back to the client. On a host with more than one
  address that is not always the address the client sent to. A client with a
  connected socket never sees the reply; a stateful firewall drops it.
- Measured (`docs/research/2026-12-18-architecture-review-validation.md`,
  finding B; probe
  `docs/research/data/2026-12-18-review-validation/probes/vip_probe.sh`):
  primary 10.9.0.1, secondary 10.9.0.100, listener on `0.0.0.0`; a request
  to `.100` is answered from `.1` and a connected client times out.
- Two things share the cause: a session's key is the client address alone,
  so one client reaching two local addresses shares one session; and a PROXY
  header on such a listener cannot name the destination (PROXY over UDP is
  currently refused at start, Issue 150 will add the per-datagram form).
- The issue names a direction and two things "to decide before any change".
  Treat the direction as a starting point to be challenged, not as settled.

## What the owner asked for

"Propose the best, optimal, ideal fix. Discover the unknown unknowns.
Challenge assumptions. Outcome-driven."

So the outcome matters, not the mechanism the issue happens to name: a
client that sends to any address a wildcard UDP listener is reachable on
gets its replies in a form it and the network path accept, on every kernel
zl4 supports, without making anything that works today stop working, and at
a cost that is known.

## Decisions to answer

For each: your recommendation, the evidence, the alternatives you
considered and why they lose, a cheap experiment that would settle it, and
your confidence.

1. **Mechanism.** How should replies on a wildcard UDP listener come to
   leave from the right source address? Consider every way you can think of,
   not only the one the issue names, including ways that avoid the problem
   rather than fix it. Say what each costs and where each fails.
2. **Exact semantics.** Precisely which address (and anything else) should
   be learned on receive, kept, compared, and named on send, across: IPv4,
   IPv6, an IPv6 wildcard socket that also takes IPv4, and every kind of
   destination a wildcard socket can receive a datagram for. List the cases
   in which a naive implementation of your mechanism would break something
   that works today, or would work on the test rig and fail in production.
3. **Session identity.** What is a session's key, and what follows from
   changing it (worker affinity under `SO_REUSEPORT`, the upstream socket,
   `balance hash`, memory, limits)?
4. **The io_uring submission path.** Today the reply is `IORING_OP_SEND`
   with an address. What should it become, on which listeners, and what
   must stay valid for how long (be precise about what the kernel reads at
   preparation, at submission and at any later retry, on the kernel floor
   and on the recommended kernel)? Where should that state live? What does
   it cost per datagram, and how would you measure that honestly under
   `docs/adr/0010-benchmark-methodology.md`?
5. **The receive buffer.** Anything learned per datagram shares the provided
   buffer with the payload, so the longest request such a listener relays
   shrinks. How should that be handled and said? Does your design interact
   with Issue 150 (a PROXY v2 header in front of every datagram) or Issue
   102 (incremental buffer consumption), and if so how should this change
   leave room for them?
6. **Surface.** Always on for wildcard listeners, a knob, or something
   else? What happens to listeners bound to one address? Read
   `docs/adr/0027-kernel-support-policy.md` (no silent fallback, no
   kernel-dependent selection) before answering.
7. **What else is wrong nearby.** Anything in the same code path that the
   issue does not mention and that a fix should either cover or explicitly
   leave: name it, with evidence.
8. **Proof.** What tests and what recorded evidence would convince a
   sceptical owner that the fix works on a real system and regresses
   nothing? Which of those can run in the repository's unprivileged test
   suite and which need a privileged rig?

## Constraints and context

- Kernel floor 6.12, recommended kernel 6.18.60+
  (`docs/adr/0027-kernel-support-policy.md`). Core kernel features must
  exist at the floor.
- Shared-nothing workers, one ring each (`docs/adr/0002`, `0003`), lifetime
  by reference count (`docs/adr/0006`).
- A datagram is relayed whole or dropped whole and counted (`src/udp.zig`
  header comment, `README.md` "UDP" section).
- Benchmarks follow `docs/adr/0010-benchmark-methodology.md`. A loopback
  rate check is a sanity check, not a benchmark.
- Standing decisions: `docs/agents/decisions.md`, `AGENTS.md`. Issue 77 work
  is out of scope.
- Relevant code: `src/udp.zig` (sessions, `forward`, `reply`),
  `src/worker.zig` (`Listener`, `takeListeners`, `armUdpRecv`, `submitFor`,
  `submitForPrepared`, `reserve`), `src/sys.zig` (`Addr`, `makeListener`),
  `src/send_pipeline.zig` (`SendCtx`, the existing `SENDMSG` use on TCP),
  `src/main.zig` (what a UDP listener says at start), `src/tcp.zig` around
  the PROXY destination for a wildcard TCP listener.

## What you may do

- Read anything in this repository. Do not modify product code, tests,
  docs, git state or the issue tracker.
- Research freely (web, kernel source). Cite what you rely on: file and
  function for kernel code, with the kernel version.
- Run cheap experiments. The host is macOS; Linux is available through
  Docker (`docker run --rm --privileged ...`, an arm64 Linux 6.8 VM kernel,
  which is below zl4's floor but fine for socket-level facts; say so when a
  result comes from it). Name any container you start `council-<your
  model>-*` and remove it when done. Do not create, start, stop or use Lima
  virtual machines: the ones on this host belong to other work.
- Write only inside `council/issue-149-wildcard-udp-source/`, and only your
  own report and scratch files prefixed with your model name.

## Your report

Write it to `council/issue-149-wildcard-udp-source/<your-model-name>.md`.
Answer the eight decisions in order. For every factual claim say whether you
**ran** it, **read** it in a primary source (cite it), or **infer** it.
End with: the three things most likely to be wrong in your own report, and
the single experiment you would run first.
