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

**Measured** (2026-12-26, arm64 virtual machine, 7.3.11, one worker, three to
five runs a cell; quiet exchanges on time, then new connections served):

| New connections a second | before | now | NGINX |
|---|---|---|---|
| 50,000, one listener | 15 to 19 %; 74 to 78 % | 100 %; 100 % | 100 %; 78 to 81 % |
| 48,000, over 16 listeners | 14 to 17 %; 71 to 75 % | 100 %; 100 % | 100 %; 82 to 93 % |
| 60,000, over 16 listeners | 9 to 14 %; 51 to 57 % | 100 %; 75 to 79 % | 100 %; 68 to 71 % |
| 32,000 with replies of 64 KiB | 12 to 14 %; 75 to 76 % | 100 %; 96 to 100 % | 100 %; 80 to 82 % |
| 4,500 with replies of 1 MiB | 14 to 17 %; 39 to 58 % | 100 %; 100 % | 100 %; 97 % |

Below saturation, in three runs each, nothing was seen to be lost: requests on
standing connections up to 200,000 a second, replies of 64 KiB up to 80,000 a
second and new connections up to 40,000 a second were on time as before, for the
same CPU. Of 40,000 new connections a second 100 % were on time, before 97 to
98 %.

**What it costs.** New connections may wait longer. Where established bulk
traffic alone fills the worker (70,000 replies of 64 KiB a second), 8,576 to
15,426 of 18,000 new connections were on time in five runs, against 16,111 to
17,367 in four runs before and 4,823 in the fifth. All were served, and the
quiet services were on time for 99.8 % or more, against 94 % in that fifth run.
At 30,000 new connections a second and nothing else, their p99 is 170 us
against 145.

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
