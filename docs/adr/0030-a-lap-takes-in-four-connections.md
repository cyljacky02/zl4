# A lap takes in at most four new connections, over all listeners

A worker no longer accepts with a multishot accept. Each TCP listener keeps one
accept that waits for a client, and once it has completed, the end of the lap
hands out the next ones: at most four over all of the worker's listeners, in
turn (`Worker.giveAccepts`, `accept_turn`). The rest stay in the listen
backlog.

**Why.** Four of the five W2-oc runs behind the GO of #167 looked perfect. In
the fifth, 40,000 new connections a second on one listener left the quiet
services on the same worker 27 % of their exchanges on time (19 % in the second
arm of the same binary, 18 % on the `main` from before #167). At 50,000 a
second it happens in every run.

The cause is a limit in the kernel. With `DEFER_TASKRUN`, one enter does at most
20 pieces of deferred work (`IO_LOCAL_TW_DEFAULT_MAX`, `io_uring/tw.h`, read at
v7.3.11) and leaves the rest queued in order. A multishot accept has no limit at
all: `io_accept` loops until the listen backlog is empty. Each connection it
takes brings several pieces of work, so beyond a certain rate the queue grows
without bound, and the work of every connection the worker already has waits
behind it. The mechanism is read from the source, and the measurements fit it:
16 a lap collapses like no limit at all, 4 does not, and neither does 16 or 64
if zl4 falls back to 1 whenever the kernel says it left work undone.

**Measured** (2026-12-26, arm64 virtual machine, 7.3.11, one worker, two or
three runs a cell; quiet exchanges on time, then new connections served):

| New connections a second | before | now | NGINX |
|---|---|---|---|
| 50,000, one listener | 15 to 18 %; 76 to 77 % | 100 %; 100 % | 100 %; 78 to 82 % |
| 48,000, over 16 listeners | 15 to 17 %; 73 to 75 % | 100 %; 100 % | 100 %; 86 to 90 % |
| 60,000, over 16 listeners | 14 %; 56 to 57 % | 100 %; 75 to 78 % | 100 %; 68 to 70 % |
| 32,000 with replies of 64 KiB | 12 to 13 %; 75 to 76 % | 100 %; 98 to 99 % | 100 %; 81 to 83 % |
| 4,500 with replies of 1 MiB | 14 to 16 %; 37 to 52 % | 100 %; 100 % | 100 %; 94 to 95 % |

Nothing was lost below saturation: requests on standing connections up to
200,000 a second, and new connections up to 40,000 a second, were on time as
before or better.

**What it costs.** Where established bulk traffic alone fills the worker, new
connections may wait longer. Beside 70,000 replies of 64 KiB a second, 14,143,
16,065 and 34 of 18,000 new connections were on time in three runs, against
1,171, 17,446 and 16,568 before. All were served.

Past what a worker can do, connections wait in the listen backlog, and with a
long one nearly all of them are late: the queue is bounded, not short. A listener
whose clients give up early is better off with a smaller `backlog`.

**Rejected.**

- *A limit for each listener.* It holds with one listener and collapses with 16
  (14 to 16 % on time), which is what a port scan does.
- *16 a lap, and 1, 2 or 4 when the kernel says it left work undone*
  (`IORING_SETUP_TASKRUN_FLAG`). As good as four a lap everywhere, and never
  better: a ring flag and a second number for nothing.
- *Queueing accepted connections in zl4.* That is a queue of our own where the
  kernel has one with a bound.

**Not measured.** Physical network cards, x86_64, several workers, and
connections that make many small exchanges each. Those bring more work each, so
four a lap could be too many for them.

**Reopen when** one of those shows quiet services late, or the kernel changes
how much deferred work an enter does.
