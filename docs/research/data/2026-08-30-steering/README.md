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
`stock -> affinity` is the gap an operator would actually see.
