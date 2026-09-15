# Graceful drain: shut listeners down synchronously, let established connections finish

On SIGTERM, listeners stop accepting, established connections run to completion, and anything still alive after `drain_timeout` (default 10s) is cut.

**Two bugs, same root cause as ADR-0006.**

1. `beginDrain` originally closed every live connection immediately. That is a hard stop, not a drain.
2. Closing the listening descriptor did not stop the port accepting, because the armed multishot accept holds its own reference to the socket — and an async close could be lost outright when a worker finished draining before io_uring issued it. Fixed with a synchronous `shutdown(listen_fd, SHUT_RDWR)`.

**Verified.** New connections refused 5/5 immediately; the in-flight connection completed with all bytes; the process exits cleanly.

**Revalidated 2026-08-28.** Confirmed. `Worker.beginDrain` cancels the armed multishot arm by `user_data`, then issues the synchronous `linux.shutdown(l.fd, SHUT_RDWR)` at `src/worker.zig:1043` before closing the descriptor and marking the listener never-re-arm; both the reference-holding and the lost-async-close reasons are recorded inline. *(Line reference corrected 2026-09-03: `src/worker.zig:748` was exact when written or when last corrected and had drifted 47 lines by the time `Worker.reserve` (#54) moved code above it; re-verified at `src/worker.zig:813`.)* It touches no live connection — `forceClose`, reached from the tick handler once `drain_deadline` passes, does that — and the run loop exits only when `conns.live == 0 and sessions.live == 0`. *(Line reference corrected 2026-08-30: `:563` was exact when written and had been pushed down onto a blank line in the run loop, between the overflow accounting and the drain check, by `isPeerAbort` (2026-08-29) and by the listener binding moving into `prepare`, with `closePrepared` and the `pinned` field beside it (2026-08-30). Re-verified: cancel, shutdown, close and the never-re-arm mark are still issued in that order, with both reasons inline.)* *(Line references corrected 2026-09-02: exact when written or when last corrected, pushed down by the recv-bundle work for issue #43 — the shadow-head field and span walker in bufring.zig, the `noteConsumed` calls in udp.zig, the stale-span and bundle paths in tcp.zig, the `features` field and knob check in worker.zig, the `recv_bundle` knob in config.zig. Mechanisms re-verified at the new lines.)*

One detail worth knowing that the original entry omitted: `beginDrain` submits immediately so the worker leaves the `SO_REUSEPORT` group promptly, handing pending SYNs to the remaining sockets in the group instead of resetting them.
