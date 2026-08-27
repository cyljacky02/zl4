# zl4 terminates TCP; XDP forwarding is a different product

**Not attempted, by reasoning rather than measurement.**

XDP runs in the driver, before the network stack, on raw frames. It cannot accelerate a proxy that terminates TCP, because termination *is* the stack. XDP-based L4 load balancing (Katran, Cilium, IPVS-style DSR) reaches millions of packets per second per core precisely by **not** terminating — which removes the proxy's two traversals from ADR-0011 entirely.

That is a different product. Connect retry, PROXY protocol, buffering and backpressure, half-close, per-connection health-driven drain — every one of those exists in zl4 because it terminates. If the requirement is >1M pps per core, the answer is XDP forwarding and zl4 is the wrong starting point.

XDP remains additive as a front end for flood filtering and SYN-cookie offload: no benefit at baseline, decisive under attack.

**Revalidated 2026-08-28.** Confirmed as a scope decision rather than a code fact — there is no XDP code, which is the expected state. The features named as termination-dependent are all present and would all be lost by a forwarding design: connect retry with `retries` and backend failure reporting (`tcp.startConnect` / `tcp.onConnect`), PROXY protocol v1 and v2 (`src/proxyproto.zig`, written synchronously post-handshake), the `recv_high` watermark with pause and re-arm (`tcp.pauseRecv`, `tcp.onSend`), independent half-close per direction (`tcp.maybeFin`, gated on `half_close`), and health-driven drain (`src/health.zig`, ADR-0008). The trade being declined is real and correctly stated.
