# Raw logs — receive-steering experiments, 2026-08-30 (second rental)

The measurement run that answered the open question in
`docs/research/2026-08-30-virtio-net-receive-steering-without-rss.md`: without
`VIRTIO_NET_F_RSS`, what actually selects the receive queue on this host?

Same shape of hardware as `../2026-08-30-nic/`: two Linode instances on a VPC in
`sg-sin-2`, a 16-vCPU `g6-dedicated-16` proxy running zl4 at eight workers and a
32-vCPU `g6-dedicated-32` load host running eight echo backends and sixteen
generators. Debian 13, kernel 6.12.88, virtio-net, `Combined: 16`.

| file | what it is |
|---|---|
| `steer-probe-1-xps-off.log` | first pass of `bench/nic-steer-probe.sh`. **Every run in it has XPS off** — see the warning below. Kept because it is what showed the experiment was testing nothing. |
| `steer-probe-2-xps-on.log` | second pass, after the bug below was fixed. This is the one with the result in it. |
| `smoke.log` | one round of `bench/nic-rounds.sh` with the new `stock` case, at `REPEATS=1 SECS=10`. A single sample per case — read the spread in `rounds.log` instead, this is here because it is where `stock` first came out ahead. |
| `rounds.log` | `bench/nic-rounds.sh`, five fresh invocations, case order rotated, two repeats per case, 15s per repeat |
| `nic-rounds-full.log` | everything the rounds run printed: per-repeat detail, `rx_cpu` softirq counts, per-worker jiffies, per-case environment dump |
| `xps-bounce.log` | the direct test of what `ethtool -L` does and does not reinstall |

## The bug in the first log, and why it is kept

`steer-probe-1-xps-off.log` labels four of its runs as being at the driver
default. **They are not. Every run in that file has XPS off**, and the file's own
headings say "driver-default" because the `driverdefault` subcommand that
produced them did nothing at all.

`nic-probe.sh driverdefault` set the channel count to the value the interface
already held. An unchanged channel count does not re-run `virtnet_set_affinity`,
so it reinstalled nothing, and the XPS map that an earlier `untune` had cleared
by hand stayed cleared for every subsequent run.

That matters because the D1 experiment it was running is *only* meaningful with
XPS on. With XPS off, `netdev_pick_tx` falls through to `skb_tx_hash`, which
hashes the socket's random `sk_txhash` — so the transmit queue does not follow
the sending CPU, and moving every worker onto one core moves nothing. The log
shows exactly that: with all eight workers pinned to cpu0, transmit was still
spread evenly across all sixteen queues (`IRQD-TX` 5.9%–7.0%).

Read from the RX table alone, that file says "receive stayed spread when the
senders collapsed, therefore receive does not follow transmit". That reading is
wrong, and it is wrong in the direction of a confident conclusion. The TX table
next to it is what catches it. This is the fourth time in this benchmark's
history that a run has produced a number that could not have distinguished its
hypothesis from the opposite, so the file stays in the tree as the worked
example.

## What the second log settles

**RSS is not negotiated, and is not offered.** `nic-probe.sh feat` on both
virtio network devices:

```
MQ(22)=1 NOTF_COAL(53)=0 HASH_REPORT(57)=0 RSS(60)=0
```

with `ethtool -x` printing its header line and then `Operation not supported`
(the `indir_size == 0` rendering, not an ioctl failure) and `ethtool -n
rx-flow-hash tcp4` reporting `None`. Nothing hashes the 4-tuple to pick a
receive queue on this host.

**Receive mirrors the guest's transmit queue.** With a 1:1 XPS map, the
discriminator is unambiguous:

- senders on cpus 0-7 → queues 0-7 take 12.2%–12.7% of receive interrupts each,
  and queues 8-15 take **0.0%** (77–124 interrupts against ~55,000)
- all eight senders collapsed onto cpu0 → transmit concentrates on queue 0
  (86.5%) and **receive follows it there** (82.8%)

That is automatic receive steering mirroring the transmit queue, exactly as the
research note's reading of the spec predicted, and it is what the first log
could not test.

## The imbalance the previous rental could not explain

`../2026-08-30-nic/` recorded receive imbalance of 1.78x to 3.97x with a
least-interrupted core that was cpu3 in 26 of 32 samples and cpu4 in the other
6 — never any other core. The research note called the mechanism
"uncharacterised, not merely unquantified".

With the driver's own XPS map, the spread across the queues the guest actually
transmits on is **1.04x** (12.2%–12.7%). There is no imbalance to explain. The
1.78x–3.97x was the harness's own doing: those runs carried the glob-order XPS
defect, which pointed eight of sixteen transmit queues at the wrong CPU, and
under receive-mirrors-transmit a mismapped transmit queue lands its receive
traffic on the wrong core by construction.

## Reading these without being misled

- **Shares, never counts.** Every experiment here changes how much CPU the proxy
  has, so absolute interrupt and packet counts move for reasons unrelated to
  steering. Only the distribution across queues is comparable between runs. The
  `throughput` line in each block says so on its own line for the same reason.
- **Read `IRQD-TX` before `IRQD-RX`.** If transmit did not concentrate when the
  senders were collapsed, the run's precondition failed and the RX table says
  nothing. This is the trap the first log fell into.
- **`IRQD-RX` and `IRQD-TX` have separate denominators.** Sharing one would
  dilute the receive share with transmit completions; a queue taking 88% of
  receive would print as 44% next to an equal volume of TX interrupts.
- **Interrupts are not packets.** NAPI coalescing means a busier queue takes
  fewer interrupts per packet, so an interrupt ratio can understate or overstate
  a packet ratio. `PKTD` lines carry the per-queue packet deltas from
  `ethtool -S` alongside, and `NOTF_COAL` is not negotiated here.
- **`stock` is not `baseline`.** They are different NIC states and the gap
  between them is large. See below.

## `stock` vs `baseline`, and what it does to the old headline

`bench/nic.sh` grew a fifth case in this run. `baseline` runs `nic-proxy.sh
untune`, which clears XPS and — measured, in `xps-bounce.log` — never puts it
back. `stock` restores what the box actually boots with.

The difference is not cosmetic. A fresh boot of this instance, read out of sysfs
before anything touched the NIC, already has the driver's 1:1 map installed:

```
tx-0 xps_cpus=0001  tx-1 xps_cpus=0002  ...  tx-15 xps_cpus=8000
```

So `baseline` is a state no operator's machine is in, and `baseline ->
affinity` — the +32.6% that ADR-0016 and the README quoted as the value of NIC
tuning — measures tuning partly against damage the harness did to itself.
`stock -> affinity` is the gap an operator would actually see, and it has the
opposite sign.

Five fresh invocations, order rotated so each case leads once, two repeats each,
requests per core-second of proxy CPU. *(One caveat found on the third rental:
the harness's `median_of` took the lower middle for an even count when these
logs were produced, so each `RESULT` here is the lower of its two repeats; the
five-invocation median is a true median. Fixed in the harness afterwards; the
per-repeat values are in `nic-rounds-full.log`.)*

| case | median | min | max | spread |
|---|---|---|---|---|
| `stock` | **47,084** | 45,462 | 48,278 | 5.8% |
| `ports` | 33,785 | 32,546 | 34,719 | 6.3% |
| `affinity` | 33,476 | 32,498 | 34,194 | 5.0% |
| `steer` | 32,877 | 32,201 | 34,353 | 6.3% |
| `baseline` | 27,851 | 26,052 | 29,348 | 11.2% |

- `stock -> affinity` **−28.9%** — tuning costs nearly a third of per-core
  efficiency against the state the box boots in. *(Narrowed by the third
  rental, `../2026-08-30-textbook/`: `affinity` is two queues per core, not the
  textbook's one, and the textbook configuration itself measures the same as
  `stock`. This gap is the cost of the queue split, not of tuning.)*
- `baseline -> affinity` **+20.2%** — the old headline, reproduced in kind, and
  measured against a state nobody is in
- `affinity -> steer` **−1.8%** — the CBPF gap, previously +5.5%, now slightly
  negative and still inside the spread. ADR-0016's "unresolved" verdict holds.

**The `stock` win is not the CPU-budget confound.** That confound is real and it
is what `baseline` suffers from: `baseline` puts only 48.2% of its receive
softirq on the worker cores and burns a median 522 jiffies on cores the proxy
cannot use. `stock` puts **100.0%** on the worker cores and burns a median of
**10** other-core jiffies — the same as `affinity`, `steer` and `ports`. The two
cases being compared are on equal footing.

Recomputing against **whole worker-core jiffies**, which counts every cycle spent
on cores 0-7 including softirq and is therefore immune to how softirq time is
attributed:

| case | req / worker-core-second | range over 10 samples |
|---|---|---|
| `stock` | **41,949** | 39,200 – 43,684 |
| `affinity` | 31,269 | 30,647 – 32,566 |

`stock -> affinity` is **−25.5%** on that metric, and the two ranges do not
overlap at any of the ten samples each.

**Why.** `net_rx` softirq invocations, median per repeat: `stock` 837,423 against
`affinity` 2,528,450 — three times fewer, for comparable throughput. `tune` maps
all sixteen transmit queues onto the eight worker cores, two per core, so every
queue carries half the traffic it otherwise would and NAPI batches half as much
per poll. At `stock`, the proxy's own core mask already restricts transmit to
eight queues, receive mirrors onto those same eight, and the driver's 1:1 IRQ
hints land them on the worker cores. The locality `tune` exists to create is
already there, and `tune` pays for it by halving the batching.
