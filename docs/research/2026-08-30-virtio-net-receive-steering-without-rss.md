# virtio-net receive steering without `VIRTIO_NET_F_RSS`

Research note, 2026-08-30. Question: why do receive interrupts for 2048 concurrent
TCP connections land ~3x unevenly across eight worker cores on a Linode
`g6-dedicated-16` (Debian 13, kernel 6.12, virtio-net, 16 combined queues), when
`ethtool -x` reports "Operation not supported"?

Everything below is sourced from the OASIS virtio specification, the Linux
v6.12 tree, the QEMU tree, and the `ethtool` userspace tree. Statements about
**this particular Linode instance** are marked as inference and kept separate
from what the sources establish. We cannot inspect the host.

---

> **Measured 2026-08-30, second rental. Every prediction below was tested and
> the mechanism is confirmed; point 4 is the exception and is refuted.** The
> results, the numbers and the raw logs are in
> [What the second rental measured](#what-the-second-rental-measured-2026-08-30)
> at the end, and in `docs/research/data/2026-08-30-steering/`. Read that section
> before acting on anything above it.

## Bottom line

**Partially fixable from the guest — but the part that is fixable is the part
the guest already controls, and it is not an indirection table.**

1. **The hypothesis is confirmed at the specification level.** Without
   `VIRTIO_NET_F_RSS`, the virtio specification defines no 4-tuple hash for
   receive-queue selection. The only steering mode available is *automatic
   receive steering*, whose normative content is "after the driver transmitted a
   packet of a flow on transmitqX, the device SHOULD cause incoming packets for
   that flow to be steered to receiveqX" (virtio-v1.3 §5.1.6.5.6). A near-uniform
   4-tuple spread is not something the device is required — or even expected — to
   produce.

2. **There is no indirection table to reshape, and there never will be one
   without a host-side change.** `ethtool -x`/`-X` are gated on
   `VIRTIO_NET_F_RSS` being *negotiated*; that bit is offered by the host. A
   guest cannot make the host offer it. **Not fixable from the guest.**

3. **But the guest picks the transmit queue, and under automatic receive
   steering the transmit queue *is* the receive queue.** In Linux v6.12,
   `virtio_net` installs an XPS CPU→TX-queue map
   (`drivers/net/virtio_net.c:3682`) and pins each virtqueue's MSI-X interrupt to
   the matching CPU (`drivers/virtio/virtio_pci_common.c:560-582`). On a 16-vCPU
   guest with 16 queue pairs that map is 1:1. So a flow transmitted from cpuN
   comes back on receive queue N and interrupts cpuN. **This is a guest-side
   loop, and every link in it is a writable knob** — `xps_cpus`, `ethtool -L
   combined`, and which core owns which connection. **Fixable from the guest, if
   the host is doing TX-mirroring.**

4. **The consequence, which is the important part:** under this mechanism the RX
   interrupt distribution is not a hash at all — it is a *mirror of the guest's
   own per-core send volume*. A 3x imbalance in RX interrupts across eight
   worker cores is then exactly a 3x imbalance in per-worker traffic. The
   steering is not failing to spread the load; it is faithfully reproducing an
   imbalance that already exists in the guest. **Inference for this instance, not
   established** — see the discriminating measurements at the end.

   **REFUTED, 2026-08-30 (measured).** The mirror is real, but there was no
   imbalance for it to reproduce. With the driver's own XPS map the spread
   across the queues the guest transmits on is **1.04x** (12.2%–12.7% of receive
   interrupts each, over eight queues). The 1.78x–3.97x recorded on the previous
   rental was produced by the harness's own glob-order XPS defect, which pointed
   eight of sixteen transmit queues at the wrong CPU — and under a mirror, a
   mismapped transmit queue delivers its receive traffic to the wrong core by
   construction. The mechanism in points 1-3 is confirmed; this inference about
   what it was doing to us is not.

The single decisive check is one file:
`/sys/bus/virtio/devices/virtio0/features`, character 61 (bit 60). See
[What to measure next time](#what-to-measure-on-the-next-rental) for the plan
that was run, and
[What the second rental measured](#what-the-second-rental-measured-2026-08-30)
for what it returned.

---

## 1. Without `VIRTIO_NET_F_RSS`, does the device hash the 4-tuple at all?

**No. The specification defines no hash for queue selection in that case.**

The virtio specification defines exactly two multiqueue modes
(virtio-v1.3-csd01 §5.1.6.5.5, "Device operation in multiqueue mode"):

> This specification defines the following modes that a device MAY implement for
> operation with multiple transmit/receive virtqueues:
> - Automatic receive steering [...] If a device supports this mode, it offers
>   the VIRTIO_NET_F_MQ feature bit.
> - Receive-side scaling [...] If a device supports this mode, it offers the
>   VIRTIO_NET_F_RSS feature bit.

The normative text for the first mode (§5.1.6.5.6, "Automatic receive steering in
multiqueue mode") is the answer to the question:

> When multiqueue is enabled by VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET command, the
> device MUST use automatic receive steering based on packet flow. Programming of
> the receive steering classificator is implicit. After the driver transmitted a
> packet of a flow on transmitqX, the device SHOULD cause incoming packets for
> that flow to be steered to receiveqX. For uni-directional protocols, or where no
> packets have been transmitted yet, the device MAY steer a packet to a random
> queue out of the specified receiveq1…receiveqn.

Three things follow, and the distinction between them matters:

- **The word "hash" does not appear.** Hash calculation is introduced only under
  `VIRTIO_NET_F_RSS` (§5.1.6.5.7) or `VIRTIO_NET_F_HASH_REPORT` (§5.1.6.5.6.4,
  "Hash calculation" — and note that section is *itself* conditioned on
  `HASH_REPORT` being negotiated: "If VIRTIO_NET_F_HASH_REPORT was negotiated and
  the device uses automatic receive steering, the device MUST support a command to
  configure hash calculation parameters"). §5.1.6.4.3 confirms the device
  attempts a per-packet hash only when `RSS` or `HASH_REPORT` was negotiated.
  With neither bit, the device has no configured hash types and no key.

- **The TX-mirroring rule is a `SHOULD`, not a `MUST`.** The `MUST` is only
  "automatic receive steering based on packet flow". **The spec is genuinely
  ambiguous here**: a device that steered by some internal flow hash, or by
  round-robin over flows, would satisfy the `MUST` while ignoring the `SHOULD`.
  So the spec establishes that *no 4-tuple hash is required or defined*; it does
  not, on its own, establish that a given device mirrors the transmit queue. That
  has to come from the host implementation (§2).

- **Flows the guest has never transmitted on may go anywhere.** "the device MAY
  steer a packet to a random queue" — relevant to inbound-only or
  newly-accepted flows before the first response byte.

For completeness, the device-side normative requirements in §5.1.6.5.6 are only
about queue-count bounds and reset behaviour ("After initialization of reset, the
device MUST queue packets only on receiveq1"; "If the destination receive queue is
being reset […] the device SHOULD re-select another random queue"). Nothing
constrains uniformity.

> Source: OASIS *Virtual I/O Device (VIRTIO) Version 1.3*, Committee Specification
> Draft 01, §5.1.3, §5.1.6.4.3, §5.1.6.5.5-§5.1.6.5.7.
> <https://docs.oasis-open.org/virtio/virtio/v1.3/csd01/virtio-v1.3-csd01.html>.
> The same wording appears in v1.2 §5.1.6.5.6 and in the current working draft
> (`device-types/net/description.tex` on `oasis-tcs/virtio-spec` master).

---

## 2. What the spec, the driver, and the host each actually do

### 2.1 Guest driver (`drivers/net/virtio_net.c`, v6.12)

The driver negotiates `VIRTIO_NET_F_MQ` and enables *N* queue pairs by sending
`VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET` (`virtnet_set_queues`, `virtio_net.c:3411`,
reached from the ethtool entry point `virtnet_set_channels`, `virtio_net.c:4069`
— quoted in §5). It sends **no** hash or RSS configuration unless `has_rss` or
`has_rss_hash_report` is set, and those are set only from the negotiated feature
bits:

```c
/* drivers/net/virtio_net.c:6474-6494 (v6.12) */
if (virtio_has_feature(vdev, VIRTIO_NET_F_HASH_REPORT))
        vi->has_rss_hash_report = true;

if (virtio_has_feature(vdev, VIRTIO_NET_F_RSS)) {
        vi->has_rss = true;
        vi->rss_indir_table_size = ...;
}
...
if (vi->has_rss || vi->has_rss_hash_report) {
        vi->rss_key_size = ...;
}
```

Without `RSS`, `rss_indir_table_size` stays 0 and no
`VIRTIO_NET_CTRL_MQ_RSS_CONFIG` command is ever sent. The driver therefore has
*no* mechanism by which to express a desired receive distribution. It only says
"use N queue pairs".

The receive virtqueues appear in `/proc/interrupts` as `virtio<n>-input.<i>` and
the transmit ones as `virtio<n>-output.<i>` (`virtio_net.c:6082-6083`) — worth
knowing when reading the imbalance numbers, since only the `input.*` lines are
receive interrupts.

### 2.2 Host: `vhost-net` does no steering

`vhost-net` is per-queue-pair. One `struct vhost_net` carries exactly two
virtqueues:

```c
/* drivers/vhost/net.c:85-87 (v6.12) */
VHOST_NET_VQ_RX = 0,
VHOST_NET_VQ_TX = 1,
VHOST_NET_VQ_MAX = 2,
```

Each instance is bound to one backend socket (one `tun`/`tap` queue fd) and
copies between that socket and its own pair of rings. It never chooses a queue.
**All steering therefore happens before vhost-net sees the packet**, in the
backend device's transmit path.

### 2.3 Host: `tun`/`tap` is where the steering lives

For the common QEMU/KVM configuration (`-netdev tap,vhost=on`), the backend is a
multiqueue `tun` device. Packets going *to the guest* are transmitted out of the
tun netdev by the host stack, so they go through `netdev_core_pick_tx` →
`ndo_select_queue`, and `tun` supplies one:

```c
/* drivers/net/tun.c:1253, 1340 */
.ndo_select_queue = tun_select_queue,
```

```c
/* drivers/net/tun.c:525-542 (v6.12) */
static u16 tun_automq_select_queue(struct tun_struct *tun, struct sk_buff *skb)
{
        struct tun_flow_entry *e;
        u32 txq, numqueues;

        numqueues = READ_ONCE(tun->numqueues);

        txq = __skb_get_hash_symmetric(skb);
        e = tun_flow_find(&tun->flows[tun_hashfn(txq)], txq);
        if (e) {
                tun_flow_save_rps_rxhash(e, txq);
                txq = e->queue_index;       /* <-- the guest's TX queue for this flow */
        } else {
                txq = reciprocal_scale(txq, numqueues);   /* <-- hash fallback */
        }

        return txq;
}
```

This is the mechanism in one function, and it answers the question directly:

- **If the flow is in the table, the queue is `e->queue_index`** — the index the
  guest used when it last transmitted on that flow. Not a hash.
- **If it is not, the queue is `reciprocal_scale(__skb_get_hash_symmetric(skb),
  numqueues)`** — a symmetric flow hash over the dissected headers, which *would*
  spread near-uniformly. So a 4-tuple hash exists in `tun`, but only as the
  fallback for flows the guest has not transmitted on.

`tun_select_queue` (`tun.c:561-575`) uses `tun_automq_select_queue` unless an eBPF
steering program has been attached (`tun_ebpf_select_queue`, `tun.c:544-559`); that
program is installed via the `TUNSETSTEERINGEBPF` ioctl (`tun.c:3377-3379`) and is
how QEMU implements RSS over vhost-net (§4.3).

`tun_net_xmit` then simply hands the skb to the selected queue's reader:

```c
/* drivers/net/tun.c:1066-1077 */
int txq = skb->queue_mapping;
...
tfile = rcu_dereference(tun->tfiles[txq]);
```

and wakes it (`tfile->socket.sk->sk_data_ready(...)`, `tun.c:1140`). That reader is
the vhost-net worker for queue pair `txq`, which fills the guest's `receiveq[txq]`
and raises that virtqueue's MSI-X interrupt.

### 2.4 How the flow-to-queue map is recorded, and how long it lives

The map is populated from the **guest's transmit** direction, in `tun_get_user`
(the path vhost-net uses to push guest TX into the host stack):

```c
/* drivers/net/tun.c:1944-1946 */
if (!rcu_access_pointer(tun->steering_prog) && tun->numqueues > 1 &&
    !tfile->detached)
        rxhash = __skb_get_hash_symmetric(skb);
...
/* drivers/net/tun.c:2017-2018 */
if (rxhash)
        tun_flow_update(tun, rxhash, tfile);
```

`tun_flow_update` (`tun.c:475-507`) stores `tfile->queue_index` — the queue the
guest transmitted on — against the symmetric flow hash, creating the entry if
absent and refreshing `e->updated = jiffies` if present. If the guest moves a flow
to a different TX queue, the entry is rewritten immediately
(`WRITE_ONCE(e->queue_index, queue_index)`).

Lifetime and capacity (all `drivers/net/tun.c`, v6.12):

| Constant | Value | Line | Meaning |
|---|---|---|---|
| `TUN_FLOW_EXPIRE` | `3 * HZ` | 118 | an entry is deleted after **3 seconds** with no guest TX on that flow |
| `TUN_NUM_FLOW_ENTRIES` | 1024 | 168 | hash buckets |
| `MAX_TAP_FLOWS` | 4096 | 116 | hard cap on tracked flows; beyond it, new flows are simply not recorded |

`tun_flow_cleanup` (`tun.c:443-473`) is the GC timer: it walks all 1024 buckets and
deletes every entry whose `updated + ageing_time` has passed, rescheduling itself
for the next expiry.

**Relevant to 2048 connections:** 2048 < 4096, so the table is not overflowing and
the imbalance is not a capacity artefact. And a proxy under continuous load
refreshes every entry far more often than every 3 seconds, so entries never
expire and the hash fallback is essentially never used after the first packet of
each connection. *(That last sentence is an inference from the constants plus the
workload description, not a measurement.)*

*(Third rental, 2026-08-30: the count that matters is flows through the tap,
and a proxy has two per connection. At 3,072 client connections — 6,144 flows —
the guest showed exactly the symptom this table predicts: receive interrupts
appearing on the eight queues the guest never transmits on, batching
collapsing, and the first rental's "knee" at 4,096 connections explained. At
1,536 connections — 3,072 flows — none of it. See
`docs/research/2026-08-30-textbook-nic-tuning-on-virtio-net.md` §"Under
load". Host mechanism still inferred; the symptom is measured.)*

### 2.5 End to end

Established by the sources, for a `tun`/`tap` + `vhost-net` backend:

```
guest worker on cpuN
  └─ netdev_pick_tx → XPS → virtio TX queue N          [net/core/dev.c:4264, virtio_net.c:3682]
       └─ vhost-net TX worker for pair N
            └─ tun_get_user → tun_flow_update(hash → N) [tun.c:2018]
                                                        ... 3s TTL, refreshed by every packet

inbound packet for that flow
  └─ host stack → dev_queue_xmit(tap) → tun_select_queue
       └─ tun_automq_select_queue: table hit → queue N  [tun.c:536]
            └─ tun_net_xmit → tfiles[N]                 [tun.c:1076]
                 └─ vhost-net RX worker for pair N
                      └─ guest receiveq N → MSI-X → cpuN [virtio_pci_common.c:578]
```

**Unknowable from the guest:** whether Linode's host is in fact QEMU/KVM with a
`tun`/`tap` + `vhost-net` backend. Akamai's own documentation states only that
"VM mode determines whether devices inside your virtual machine are
*paravirtualized* or *fully virtualized*", listing "Network: VirtIO Net" for the
former and "Network: e1000" for the latter
([techdocs.akamai.com, "Manage configuration profiles on a Linode"](https://techdocs.akamai.com/cloud-computing/docs/manage-configuration-profiles-on-a-compute-instance)).
That a host offers *both* `virtio-net` and `e1000` device models is consistent
with QEMU, but Akamai does not say so and we should not print that it does. The
backend could equally be vhost-user/DPDK, a vDPA device, or a SmartNIC — each of
which would implement "automatic receive steering" its own way while still
conforming to §5.1.6.5.6.

---

## 3. Why `ethtool -x` says "Operation not supported"

**Because the indirection table has size zero, and that is how `ethtool` prints a
zero-size table. The kernel does not return `EOPNOTSUPP` for this at all.**

The driver's size callbacks return the values from §2.1, which are zero when
`VIRTIO_NET_F_RSS` was not negotiated:

```c
/* drivers/net/virtio_net.c:5202-5210 (v6.12) */
static u32 virtnet_get_rxfh_key_size(struct net_device *dev)
{ return ((struct virtnet_info *)netdev_priv(dev))->rss_key_size; }

static u32 virtnet_get_rxfh_indir_size(struct net_device *dev)
{ return ((struct virtnet_info *)netdev_priv(dev))->rss_indir_table_size; }
```

Note that `.get_rxfh` / `.get_rxfh_indir_size` are installed **unconditionally**
in `virtnet_ethtool_ops` (`virtio_net.c:5307-5333`), so both kernel entry points
succeed:

- ioctl path: `ethtool_get_rxfh` returns `-EOPNOTSUPP` only `if (!ops->get_rxfh)`
  (`net/ethtool/ioctl.c:1216-1217`) — not our case. It proceeds and copies back
  `indir_size = 0, key_size = 0`.
- netlink path: `rss_prepare_data` likewise returns `-EOPNOTSUPP` only
  `if (!ops->get_rxfh)` (`net/ethtool/rss.c:155-157`), then `rss_prepare_get`
  builds a reply with `indir_size = 0`.

The message comes from userspace `ethtool`:

```c
/* ethtool.git, common.c:211-221 */
void print_indir_table(struct cmd_context *ctx, u64 ring_count,
                       u32 indir_size, u32 *indir)
{
        printf("RX flow hash indirection table for %s with %llu RX ring(s):\n",
               ctx->devname, ring_count);

        if (!indir_size)
                printf("Operation not supported\n");
        ...
```

`print_rss_hkey` immediately below behaves the same way for a zero-length key.
Both are reached from the ioctl path (`ethtool.c:4162-4168`) and the netlink path
(`netlink/rss.c:162-164`).

> Source: <https://git.kernel.org/pub/scm/network/ethtool/ethtool.git/>

**Practical consequence:** the header line *"RX flow hash indirection table for
eth0 with 16 RX ring(s):"* still prints, and the ring count still reads 16, because
`virtnet_get_rxnfc` answers `ETHTOOL_GRXRINGS` with `vi->curr_queue_pairs`
(`virtio_net.c:5275-5277`). So a report of "16 RX rings, Operation not supported"
is not contradictory — it is the expected output of a multiqueue virtio-net
without RSS. *(Inference: the reported "Operation not supported" is this
rendering rather than a hard ioctl failure. Confirm by capturing the full stdout
of `ethtool -x`, which distinguishes the two — see §7.)*

### What must be negotiated for `-x` / `-X` to work

| You want | Requires | Source |
|---|---|---|
| non-empty indirection table in `ethtool -x` | `VIRTIO_NET_F_RSS` (bit 60) | `virtio_net.c:6477-6482` |
| non-empty RSS key in `ethtool -x` | `VIRTIO_NET_F_RSS` **or** `VIRTIO_NET_F_HASH_REPORT` | `virtio_net.c:6488-6494` |
| `ethtool -X ... equal N` / `weight` | `VIRTIO_NET_F_RSS`; `virtnet_set_rxfh` returns `-EOPNOTSUPP` if `!vi->has_rss` | `virtio_net.c:5243-5245` |
| `ethtool -X ... hkey` | `RSS` or `HASH_REPORT`; else `-EOPNOTSUPP` | `virtio_net.c:5252-5258` |
| `ethtool -N ... rx-flow-hash` | `virtnet_set_hashflow`, which needs the hash config path (`RSS`/`HASH_REPORT`) | `virtio_net.c:5289-5303` |

Only `ETH_RSS_HASH_TOP` (Toeplitz) is ever reported or accepted
(`virtio_net.c:5226`, `5239-5241`), matching the spec's "RSS […] with Toeplitz hash
calculation" (§5.1.3, `VIRTIO_NET_F_RSS(60)`).

**These are all guest-visible consequences of a host-side decision.** The feature
bit is offered by the device; the guest can only accept or decline it.

---

## 4. `VIRTIO_NET_F_RSS` and `VIRTIO_NET_F_HASH_REPORT`

### 4.1 What they are

From the spec's feature-bit list (virtio-v1.3 §5.1.3):

> **VIRTIO_NET_F_HASH_REPORT(57)** Device can report per-packet hash value and a
> type of calculated hash.
>
> **VIRTIO_NET_F_RSS(60)** Device supports RSS (receive-side scaling) with
> Toeplitz hash calculation and configurable hash parameters for receive steering.

Both require `VIRTIO_NET_F_CTRL_VQ`. They are orthogonal: `RSS` *steers* by the
hash; `HASH_REPORT` *reports* the hash to the driver in an extended
`virtio_net_hdr` (adding `hash_value`, `hash_report`, `padding_reserved` — spec
§5.1.6, and see the 12-vs-20 byte header note) without changing steering.
`RSS` brings an indirection table and a configurable key
(`VIRTIO_NET_CTRL_MQ_RSS_CONFIG`); `HASH_REPORT` without `RSS` brings only key and
hash-type configuration (`VIRTIO_NET_CTRL_MQ_HASH_CONFIG`, §5.1.6.5.6.4) layered
on top of automatic receive steering.

UAPI constants (`include/uapi/linux/virtio_net.h`, v6.12):

```c
#define VIRTIO_NET_F_HASH_REPORT  57  /* Supports hash report */
#define VIRTIO_NET_F_RSS          60  /* Supports RSS RX steering */
```

### 4.2 When they were added

**Specification.** Absent from virtio 1.1: the v1.1 Committee Specification Public
Review Draft 01 contains zero occurrences of `VIRTIO_NET_F_RSS` or
`VIRTIO_NET_F_HASH_REPORT` (verified by text search of
<https://docs.oasis-open.org/virtio/virtio/v1.1/csprd01/virtio-v1.1-csprd01.html>).
They first appear in **virtio 1.2** (§5.1.6.5.7 "Receive-side scaling (RSS)",
§5.1.6.4.3 "Hash calculation for incoming packets") and are unchanged in 1.3.

**Linux.** Four commits by Andrew Melnychenko, all authored 2022-03-28:

| Commit | Subject |
|---|---|
| `c1ddc42da2b2` | drivers/net/virtio_net: Fixed padded vheader to use v1 with hash. |
| `c7114b1249fa` | drivers/net/virtio_net: Added basic RSS support. |
| `91f41f01d219` | drivers/net/virtio_net: Added RSS hash report. |
| `c11708209df2` | drivers/net/virtio_net: Added RSS hash report control. |

First released in **Linux v5.18** — verified directly: `drivers/net/virtio_net.c`
at tag `v5.17` contains 0 occurrences of `VIRTIO_NET_F_RSS`, at tag `v5.18` it
contains 4.

Later work refined it — notably `Philo Lu`'s series of 2024-11-07 ("Support
dynamic rss indirection table size", "Sync rss config to device when
virtnet_probe", "Update rss when set queue") which landed for v6.13, i.e. *after*
6.12. Kernel 6.12 therefore has RSS support, but a slightly older variant. None of
this changes the no-RSS case, which is what applies here.

> Source: <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/log/drivers/net/virtio_net.c>

### 4.3 Which host stacks negotiate them

**QEMU** (`hw/net/virtio-net.c`, verified at tag `v9.1.0`):

```c
/* hw/net/virtio-net.c:3956-3960 */
DEFINE_PROP_BIT64("mq",   VirtIONet, host_features, VIRTIO_NET_F_MQ, false),
DEFINE_PROP_BIT64("rss",  VirtIONet, host_features, VIRTIO_NET_F_RSS, false),
DEFINE_PROP_BIT64("hash", VirtIONet, host_features, VIRTIO_NET_F_HASH_REPORT, false),
```

**All three default to `false`.** A plain `-device virtio-net-pci` never offers
RSS or hash report. (`mq` is separately implied when `queues=` > 1 is set on the
netdev; the `mq` property itself also defaults off.)

With a vhost backend there is a second gate:

```c
/* hw/net/virtio-net.c:794-801 (v9.1.0), inside virtio_net_get_features() */
if (!get_vhost_net(nc->peer)) {
    return features;
}

if (!ebpf_rss_is_loaded(&n->ebpf_rss)) {
    virtio_clear_feature(&features, VIRTIO_NET_F_RSS);
}
features = vhost_net_get_features(get_vhost_net(nc->peer), features);
```

So over **vhost-net**, RSS is offered only if QEMU successfully loaded its eBPF
RSS program, which it then attaches to the tap device
(`virtio_net_attach_ebpf_to_backend` → `nc->info->set_steering_ebpf` →
`TUNSETSTEERINGEBPF`, `tun.c:3377`). That program replaces
`tun_automq_select_queue` with `tun_ebpf_select_queue`. Loading it needs the right
privileges and a kernel with the required BPF features; when it fails, QEMU
silently drops the RSS bit and the guest is back to automatic receive steering.
Also note `VIRTIO_NET_F_HASH_REPORT` is cleared outright when the peer has no
vnet header (`virtio-net.c:780`).

QEMU `master` has restructured this (`virtio_net_get_features` now consults
`n->rss_data.peer_hash_available` / `peer_hash_types`, allowing a backend such as
vhost-user or vDPA to supply the hashing itself rather than requiring QEMU's eBPF
program), but the `rss` / `hash` properties still default off.

**vhost-net (kernel)**: implements no steering at all (§2.2). It neither offers
nor blocks RSS on its own; it only intersects the feature set
(`vhost_net_get_features`). Steering with RSS over vhost-net is done by the eBPF
program in `tun`.

**vhost-user**: the RSS implementation lives in the backend process (e.g. a DPDK
vswitch) and is negotiated through the vhost-user protocol. Whether a given
vhost-user backend offers it is backend-specific; we did not verify any
particular one, so treat this row as unverified beyond QEMU's plumbing above.

**Other VMMs** (checked directly against their sources):

- **Cloud Hypervisor** (`virtio-devices/src/net.rs`, `main`): offers
  `VIRTIO_NET_F_MQ` only. No `VIRTIO_NET_F_RSS`, no `VIRTIO_NET_F_HASH_REPORT`.
- **Firecracker** (`src/vmm/src/devices/virtio/net/device.rs`, `main`): the
  advertised feature set is CSUM/GUEST_CSUM/TSO/UFO/MAC/MRG_RXBUF/MTU — no MQ,
  no RSS. Single queue pair.

**Public cloud hypervisors**: no first-party statement was found from Akamai/Linode
about which host stack or backend they run, nor about which virtio-net feature
bits they offer. **Unknown, and not inferable from inside the guest** except by
reading the negotiated feature bitmap (§7). Note also that the major hyperscalers'
high-performance NICs are not virtio at all (they present their own SR-IOV
devices), so their behaviour is not evidence about a virtio-net guest either way.

---

## 5. If receive-queue selection follows the transmit queue, what picks the transmit queue?

**In Linux v6.12 the answer is XPS, and `virtio_net` configures XPS itself.**

### 5.1 `virtio_net` has no `ndo_select_queue`

`virtnet_netdev` (`drivers/net/virtio_net.c:5874-5891`) does **not** define
`.ndo_select_queue`. (Contrast `tun`, which does — `tun.c:1253`.) So guest TX
queue selection falls to the generic path.

### 5.2 The generic path

```c
/* net/core/dev.c:4264-4289 (v6.12) */
u16 netdev_pick_tx(struct net_device *dev, struct sk_buff *skb,
                   struct net_device *sb_dev)
{
        struct sock *sk = skb->sk;
        int queue_index = sk_tx_queue_get(sk);
        ...
        if (queue_index < 0 || skb->ooo_okay ||
            queue_index >= dev->real_num_tx_queues) {
                int new_index = get_xps_queue(dev, sb_dev, skb);

                if (new_index < 0)
                        new_index = skb_tx_hash(dev, sb_dev, skb);
                ...
        }
        return queue_index;
}
```

Order of precedence:

1. **Cached per-socket queue** (`sk_tx_queue_get`). Sticky once set, *except*
   that TCP sets `skb->ooo_okay` when there is no unacknowledged data in flight,
   which permits a re-pick. So a mostly-idle connection can migrate queues; a
   busy one will not.
2. **XPS** (`get_xps_queue`, `dev.c:4215-4252`). Tries the RX-queue map
   (`XPS_RXQS`, keyed on `sk_rx_queue_get(sk)`) first, then the CPU map
   (`XPS_CPUS`), keyed on `skb->sender_cpu - 1`, which
   `netdev_core_pick_tx` sets to the running CPU (`dev.c:4298-4301`).
   Inside `__get_xps_queue_idx` (`dev.c:4188-4212`): **if the CPU maps to exactly
   one queue (`map->len == 1`) that queue is used unconditionally**; if it maps to
   several, `reciprocal_scale(skb_get_hash(skb), map->len)` picks among them.
3. **`skb_tx_hash`** (`dev.c:3243-3274`) as the last resort:
   `reciprocal_scale(skb_get_hash(skb), qcount)`.

A detail worth recording, because it is easy to assume otherwise: for a locally
generated TCP segment, `skb_get_hash()` is **not** a 4-tuple hash. TCP stamps the
skb from the socket:

```c
/* include/net/sock.h:2299-2307 (v6.12) */
static inline void skb_set_hash_from_sk(struct sk_buff *skb, struct sock *sk)
{
        u32 txhash = READ_ONCE(sk->sk_txhash);
        if (txhash) {
                skb->l4_hash = 1;
                skb->hash = txhash;
        }
}
```

and `sk_txhash` is a per-socket **random** value (`sk_set_txhash`,
`include/net/sock.h:2038-2042`: `WRITE_ONCE(sk->sk_txhash, net_tx_rndhash())`).
Uniform in expectation across many sockets, but not derived from the 4-tuple, and
it can be re-randomised on rehash (`sk_rethink_txhash`).

### 5.3 `virtio_net` installs the XPS map, and pins the IRQs to match

```c
/* drivers/net/virtio_net.c:3651-3688 (v6.12), virtnet_set_affinity() */
num_cpu = num_online_cpus();
stride  = max_t(int, num_cpu / vi->curr_queue_pairs, 1);
stragglers = num_cpu >= vi->curr_queue_pairs ? num_cpu % vi->curr_queue_pairs : 0;
cpu = cpumask_first(cpu_online_mask);

for (i = 0; i < vi->curr_queue_pairs; i++) {
        group_size = stride + (i < stragglers ? 1 : 0);
        for (j = 0; j < group_size; j++) {
                cpumask_set_cpu(cpu, mask);
                cpu = cpumask_next_wrap(cpu, cpu_online_mask, nr_cpu_ids, false);
        }
        virtqueue_set_affinity(vi->rq[i].vq, mask);
        virtqueue_set_affinity(vi->sq[i].vq, mask);
        __netif_set_xps_queue(vi->dev, cpumask_bits(mask), i, XPS_CPUS);
        cpumask_clear(mask);
}
```

On a 16-vCPU guest with 16 queue pairs, `stride == 1` and `stragglers == 0`, so
**each queue `i` gets exactly the CPU `i`**, and `map->len == 1` in
`__get_xps_queue_idx`. Transmit queue selection is then fully deterministic:
*the queue index equals the sending CPU index.*

And the interrupt goes back to that same CPU. `virtqueue_set_affinity` reaches:

```c
/* drivers/virtio/virtio_pci_common.c:571-580 (v6.12), vp_set_vq_affinity() */
if (vp_dev->msix_enabled) {
        mask = vp_dev->msix_affinity_masks[info->msix_vector];
        irq  = pci_irq_vector(vp_dev->pci_dev, info->msix_vector);
        if (!cpu_mask)
                irq_update_affinity_hint(irq, NULL);
        else {
                cpumask_copy(mask, cpu_mask);
                irq_set_affinity_and_hint(irq, mask);
        }
}
```

`irq_set_affinity_and_hint` **sets** the affinity, not merely a hint (the header
comment on `virtqueue_set_affinity`, `include/linux/virtio_config.h:311-317`,
still calls it "best-effort […] the affinity hint may not be set due to config
support, irq type and sharing", so this is not unconditional). A running
`irqbalance` may subsequently move it; a guest can check
`/proc/irq/<n>/smp_affinity_list` against `effective_affinity_list`.

### 5.4 Can a guest influence receive spreading?

**Yes — if the host is doing TX-mirroring.** Each of these is a real, documented
knob:

| Lever | What it changes | Source |
|---|---|---|
| `/sys/class/net/eth0/queues/tx-N/xps_cpus` | which TX queue(s) a core uses. Widening a core's mask to several queues makes `__get_xps_queue_idx` hash among them (`map->len > 1`), spreading one core's flows over several RX queues. Clearing every mask disables XPS for the device and falls through to `skb_tx_hash`, spreading by per-socket random hash over **all** queues. | `dev.c:4188-4212`, `dev.c:4274-4277` |
| `ethtool -L eth0 combined N` | `virtnet_set_channels` → `VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET`, then re-runs `virtnet_set_affinity`, rebuilding both the XPS map and the IRQ pinning. Only `combined` is accepted; separate rx/tx counts return `-EINVAL`. | `virtio_net.c:4069-4104` (`virtnet_set_channels`), `virtio_net.c:3411` (`virtnet_set_queues`) |
| which core owns a connection | under TX-mirroring this *is* the RX-queue assignment. `SO_REUSEPORT` group balance, `SO_ATTACH_REUSEPORT_CBPF`, `SO_INCOMING_CPU`, or simply worker→core pinning all move it. | — |
| `/sys/class/net/eth0/queues/rx-N/rps_cpus` (RPS/RFS) | redistributes **softirq protocol processing** after the fact. It does **not** move the hardware interrupt — the `virtioN-input.i` count in `/proc/interrupts` will not change. Useful for CPU balance, useless for making the interrupt histogram flat. | — |
| `TUNSETSTEERINGEBPF` on the tap device | replaces the steering entirely — **host-side only**, not available to a guest. | `tun.c:3377` |

The lever a guest does **not** have is the indirection table (§3).

---

## 6. Bottom line, in full

**What the sources establish:**

- Without `VIRTIO_NET_F_RSS`, the virtio specification neither defines nor
  requires a 4-tuple hash for receive-queue selection. The only defined mode is
  automatic receive steering, whose stated intent is to mirror the guest's
  transmit queue (§5.1.6.5.6). Expecting near-uniform spreading from a 4-tuple
  hash is expecting something the device never promised.
- The reference host implementation (Linux `tun` + `vhost-net`) does exactly
  that: `tun_automq_select_queue` returns the flow's recorded guest TX queue, and
  only falls back to a symmetric flow hash for flows it has not seen the guest
  transmit on (`tun.c:525-542`).
- `ethtool -x` cannot show an indirection table because there is none; the
  message is `ethtool` rendering `indir_size == 0` (`common.c:219-220`), not a
  kernel error. Getting a real table requires the *host* to offer
  `VIRTIO_NET_F_RSS`.
- In the guest, `virtio_net` sets up a CPU→TX-queue XPS map and pins each
  virtqueue's interrupt to the matching CPU (`virtio_net.c:3682`,
  `virtio_pci_common.c:578`). With 16 vCPUs and 16 queue pairs this is 1:1.

**What is inferred about this Linode instance, and must be confirmed:**

- That the host offers neither `RSS` nor `HASH_REPORT`. Strongly suggested by the
  `ethtool -x` output, but read the feature bitmap to be sure.
- That the backend is doing TX-mirroring rather than some other flow-based
  steering. The spec permits either; only measurement distinguishes them.
- That the 3x imbalance is therefore a faithful reflection of unequal per-worker
  traffic rather than a steering defect. **This is the least-supported claim in
  this document and the most consequential** — if it holds, chasing NIC-level
  spreading is chasing the wrong thing, and the work belongs in how connections
  and bytes are distributed across workers. If it does not hold, the host is doing
  something we have not characterised.

**Is it fixable from the guest?** The indirection table: no. The distribution: yes,
if TX-mirroring holds — by changing XPS, the queue-pair count, or which worker
owns which connection. But note what "fixing" would mean: under TX-mirroring, a
flat interrupt histogram achieved by widening XPS masks decouples the RX queue
from the sending core, which **costs the cache locality that the current
arrangement gets for free**. Given ADR-0011 ("the cost is the kernel's packet
path") that trade is not obviously worth making, and should be measured on
throughput, not on the flatness of `/proc/interrupts`.

---

## What the 2026-08-30 run logs already settle

*Added after the research above, by re-reading the raw logs of the NIC run
(`docs/research/data/2026-08-30-nic/nic-rounds-full.log`, 32 `rx_cpu` samples
across four rounds and four cases).
This section is **measured on our own instance**, not sourced from upstream, and
it changes two of the questions below.*

### The imbalance is not a mirror of per-worker load — refuted

This is the document's own "least-supported and most consequential" inference
(§6), and the existing data refutes it.

`bench/nic.sh` records per-worker CPU (`workers <min>-<max> jiffies over 8
threads, spread N%`) and per-CPU `net_rx` softirq counts (`rx_cpu`) from the same
run over the same window. In **7 of 32 samples the worker CPU spread was under
5%** while the `rx_cpu` imbalance across cores 0-7 in those same samples ran
**1.78x to 3.97x**:

| worker CPU spread | `rx_cpu` max/min |
|---|---|
| 0.6% | 1.78x |
| 0.8% | 3.56x |
| 1.1% | 2.20x |
| 2.6% | 3.97x |
| 2.7% | 3.19x |
| 2.8% | 2.67x |
| 4.4% | 3.37x |

Eight workers doing CPU-identical work to within 0.6% still received receive
softirq in a 1.78x spread, and in the worst case 3.97x. Whatever selects the
receive queue on this host, it is **not** tracking per-worker volume. Measurement
C below is therefore already answered, and the answer is no.

Two caveats that keep this at "refuted", not "explained". `rx_cpu` counts
`net_rx` softirq invocations, not packets or hardware interrupts, and NAPI
coalescing breaks the proportionality between them — this is the document's own
caveat and it still applies. Worker jiffies measure total proxy CPU per thread,
which includes both directions and all proxy work, not inbound packet count.
Both are proxies for the quantities that matter; they are simply not proxies
that can be 0.6% apart and 3.97x apart at the same time for the same reason.

### The minimum has an identity, and it persists across configurations

The least-interrupted core was **cpu3 in 26 of 32 samples and cpu4 in the other
6 — never any other core**, across all four cases including the untuned
`baseline`. The pre-run IRQ snapshot shows the same shape at the queue level:
`virtio2-input.3` at 1.67M against 2.83M for queues 0-2, and `input.11` (pinned
to the same cpu3) at 1.46M against 2.4-2.7M for queues 8-10.

A per-flow hash would not single out one core run after run, and neither would a
faithful mirror of eight symmetric workers. This is the sharpest single clue in
the data and it is not explained by anything in this document.

### `ethtool -x` — §3's reading confirmed on this instance

The run's environment dump captured the full stdout, which is exactly the
discriminator §3 asks for:

```
RX flow hash indirection table for eth1 with 16 RX ring(s):
Operation not supported
RSS hash key:
Operation not supported
```

The header line printed **before** the message. That is `ethtool` rendering
`indir_size == 0` (`common.c:219-220`), not an ioctl failure — the size-0 path,
as predicted. Measurement A's `ethtool` half needs no re-run; the feature-bitmap
read still does, since only that distinguishes "RSS not offered by the host"
from "offered but not negotiated".

### What this does *not* settle: which queues are in use

An earlier reading of `rx_cpu` — that cores 8-15 take essentially zero, implying
only queues 0-7 are transmitted on — **does not hold**. The IRQ dump shows the
harness pinned all sixteen queues onto the eight worker cores, two per core
(`input.8`→cpu0, `input.9`→cpu1, … `input.15`→cpu7). All sixteen queues carry
millions of interrupts. `rx_cpu` reading zero above core 7 is the harness's own
pinning, not a property of host steering, and it says nothing about
TX-mirroring either way.

Measurement B below therefore still needs running, and needs running
**untuned**, so that the driver's own 1:1 affinity is what is being observed
rather than the harness's 2:1 remap.

### Net effect on the plan below

- **C is answered** — do not spend rental time on it.
- **A is half answered** — read the feature bitmap; skip the `ethtool -x` re-run.
- **B and D are untouched and are now the whole question.** D1 in particular
  (collapse every worker onto one core, see whether receive follows) is the
  cheapest discriminator available and is worth running first, because the
  finding above means the mechanism is genuinely not understood rather than
  merely unquantified.

---

## What to measure on the next rental

Ordered by how much each one settles. Every command runs in the guest.

### A. Is RSS negotiated at all? (settles §1, §3, §4 for this host)

```sh
# 64-character bitstring of the NEGOTIATED feature bits. Character index i (0-based)
# is feature bit i.  bit 22 = MQ, bit 57 = HASH_REPORT, bit 60 = RSS.
for d in /sys/bus/virtio/devices/virtio*; do
  echo "== $d ($(cat $d/device 2>/dev/null))"
  f=$(cat $d/features)
  echo "  MQ(22)=${f:22:1}  HASH_REPORT(57)=${f:57:1}  RSS(60)=${f:60:1}"
done
```

*Source for the format:* `features_show`, `drivers/virtio/virtio.c:47-61` — one
character per bit, low bit first, over `sizeof(dev->features)*8 == 64` bits
(`include/linux/virtio.h:150`). **Can distinguish:** whether the device offered
RSS/HASH_REPORT and the driver took it. **Cannot distinguish:** anything about how
the host steers when RSS is absent. Bits ≥ 64 (e.g. `RSS_CONTEXT(64)`) are not
shown by this file on 6.12.

```sh
ethtool -i eth0                 # driver/bus, confirm virtio_net
ethtool -x eth0; echo "exit=$?" # capture FULL stdout, not just the message
ethtool -n eth0 rx-flow-hash tcp4
ethtool -l eth0                 # combined max vs current
```

Capturing all of `ethtool -x` matters: `RX flow hash indirection table for eth0
with 16 RX ring(s):` followed by `Operation not supported` means "size 0"
(`common.c:219`); a bare `Cannot get RX flow hash indir size and/or key size:
Operation not supported` would mean the ioctl itself failed, which the v6.12
driver should not do.

### B. Which queues and cores are actually in play? (settles the TX-mirroring question)

```sh
# receive interrupts only; virtioN-input.i are RX, virtioN-output.i are TX completions
grep -E 'virtio[0-9]+-(input|output)' /proc/interrupts

# the XPS map virtio_net installed
for q in /sys/class/net/eth0/queues/tx-*; do
  echo "$q -> $(cat $q/xps_cpus)"
done

# where the IRQs really landed (irqbalance may have overridden the driver)
for i in $(grep -oE '^ *[0-9]+(?=:.*virtio)' -P /proc/interrupts); do
  echo "irq $i: want=$(cat /proc/irq/$i/smp_affinity_list) eff=$(cat /proc/irq/$i/effective_affinity_list)"
done
systemctl is-active irqbalance
```

**The single most discriminating observation:** with 16 queue pairs and 8 busy
worker cores, *do queues 8–15 (or whichever indices no worker occupies) receive
essentially zero `input.*` interrupts?*

- **Near-zero on the unused queues** → consistent with TX-mirroring, since only
  the queues the guest transmits on can receive. It does **not prove** mirroring:
  a host hashing over `curr_queue_pairs` would still use all 16, so silence on 8
  of them refutes the "host hashes over all queues" story.
- **Traffic on all 16** → refutes TX-mirroring outright; the host is choosing
  queues by something other than the guest's TX queue.

### C. Is the imbalance just per-worker load? (settles §6's weakest claim)

```sh
# per-queue packet counters, before/after a fixed-duration run
ethtool -S eth0 | grep -E 'rx_queue_[0-9]+_(packets|bytes)'
```

Compare the per-RX-queue **packet** ratios against the per-worker
connection/byte ratios from zl4's own counters over the same window. If the
interrupt ratio, the per-queue packet ratio, and the per-worker byte ratio all
agree at ~3x, the steering is doing its job and the imbalance is upstream of it.

**Caveat that must not be skipped:** interrupts are not packets. NAPI coalescing
means a busier queue takes *fewer* interrupts per packet, so a 3x interrupt ratio
can understate or overstate the packet ratio. `VIRTIO_NET_F_NOTF_COAL` /
`VQ_NOTF_COAL` (bits 53/52) add device-side coalescing that can differ per queue.
Always read `ethtool -S` alongside `/proc/interrupts`, and check
`ethtool -c eth0`.

### D. Two cheap causal experiments

Both are reversible; run each with a fixed-duration load and diff
`/proc/interrupts` and `ethtool -S`.

**D1 — collapse the senders.** Temporarily pin all workers to a single core.

- TX-mirroring predicts **all** RX traffic collapses onto that core's one queue.
- A host-side 4-tuple hash predicts **no change** in the RX spread.

This is the cleanest single discriminator and needs no sysfs writes.

**D2 — disable XPS.** Clear every TX queue's mask, forcing `netdev_pick_tx`
through `skb_tx_hash`:

```sh
for q in /sys/class/net/eth0/queues/tx-*; do echo 0 > $q/xps_cpus; done
# restore: re-run `ethtool -L eth0 combined 16`, which calls virtnet_set_affinity
```

- TX-mirroring predicts the RX spread **widens to all 16 queues** (per-socket
  random `sk_txhash`, `sock.h:2299`), decoupled from the worker cores — and
  probably costs throughput, since RX now interrupts a core that does not own
  the connection.
- A host-side hash predicts **no change**.

Note the interaction with `sk_tx_queue_get` caching: existing connections keep
their cached queue until `skb->ooo_okay` allows a re-pick (`dev.c:4272`), so
establish fresh connections after the change rather than reusing the old ones.

### E. What none of this can tell us

Whether the backend is `tun`/`tap` + `vhost-net`, vhost-user, vDPA, or hardware;
what the host's flow-table TTL or capacity actually is; whether the host runs the
`tun` code quoted here at all. Those are host facts. The measurements above can
only tell us whether the *observable behaviour* matches what the Linux `tun`
implementation would produce — "not refuted", never "confirmed".

---

## What the second rental measured (2026-08-30)

Two Linode instances, 41 minutes, ~$0.90. Raw logs and the full result tables in
`docs/research/data/2026-08-30-steering/`. Everything in this section is measured
on our own instance; nothing here is sourced from upstream.

### A — RSS is not negotiated, and is not offered

Both virtio network devices, from `/sys/bus/virtio/devices/virtio*/features`:

```
MQ(22)=1 NOTF_COAL(53)=0 HASH_REPORT(57)=0 RSS(60)=0
```

alongside `ethtool -x` printing its header line and then `Operation not
supported` — the `indir_size == 0` rendering §3 predicted, not an ioctl failure —
and `ethtool -n rx-flow-hash tcp4` reporting `None`. §1, §3 and §4 are settled
for this host: nothing hashes the 4-tuple to pick a receive queue.

The bitmap reports *negotiated* bits, so on its own it cannot separate "the host
never offered RSS" from "the driver declined it". The v6.12 driver accepts RSS
when offered, so the host is not offering it.

### D1 — receive mirrors the transmit queue. Confirmed.

With a 1:1 XPS map, holding the NIC state and the offered load fixed and moving
only the cores the workers sit on:

| senders on | queues 0-7 | queues 8-15 |
|---|---|---|
| cpus 0-7 | 12.2%-12.7% each | **0.0%** each (77-124 interrupts against ~55,000) |
| cpu0 only | queue 0 alone takes **82.8%** | ~1.2% each |

and in the collapsed run transmit concentrated on queue 0 at 86.5% — receive
followed it there. This is §2.5's mechanism, end to end, on this instance.

It also answers **B** by this note's own decision rule: with the driver's 1:1 map
and workers on eight cores, the eight queues the guest never transmits on take
essentially nothing. A host hashing over `curr_queue_pairs` would have used all
sixteen.

### The first pass measured nothing, and that is the finding worth keeping

The same experiment, run before the XPS map was actually installed, produced a
clean, even, confident table across all sixteen queues in *both* placements —
which reads as "receive does not follow transmit", the exact opposite of the
truth.

The cause: with XPS off, `netdev_pick_tx` falls through to `skb_tx_hash`, which
hashes the socket's random `sk_txhash`. The transmit queue never followed the
sending CPU, so moving the senders moved nothing, so there was nothing for
receive to mirror. D1's premise had failed silently.

The check that catches it is one line: **read the TX distribution before the RX
distribution.** If transmit did not concentrate when the senders were collapsed,
the run cannot answer the question. `docs/research/data/2026-08-30-steering/`
keeps that log for this reason.

This also corrects §D1's own instruction that the experiment "needs no sysfs
writes". It needs one, or it needs XPS verified first — because the state it
silently depends on is not the state a harness run leaves behind.

### The XPS default, and what `ethtool -L` does not do

§5.3 says `virtio_net` installs the XPS map. It does, at boot — read out of
sysfs on a fresh reboot before anything touched the NIC:

```
tx-0 xps_cpus=0001  tx-1 xps_cpus=0002  ...  tx-15 xps_cpus=8000
```

What is new is how easily that is lost and how hard it is to get back.
`virtnet_set_affinity` runs when the channel count **changes**. Setting the count
to the value it already holds is a no-op, so `ethtool -L eth1 combined 16` on an
interface already at 16 reinstalls nothing (`xps-bounce.log`):

| | tx-0 | tx-15 |
|---|---|---|
| driver default | `0001` | `8000` |
| after clearing by hand | `0000` | `0000` |
| after `ethtool -L combined 16` (unchanged) | `0000` | `0000` |
| after `ethtool -L combined 8` (changed) | `0003` | — |
| after `ethtool -L combined 16` (changed back) | `0001` | `8000` |

`bench/nic-proxy.sh untune` clears XPS by hand and then relies on exactly that
no-op call to restore it, so `bench/nic.sh`'s `baseline` case runs with XPS off
for the rest of the boot. That is a state no operator's machine is in.

### The consequence for tuning, which is not a question this note set out to ask

Adding a `stock` case — the NIC exactly as the driver leaves it at boot — put a
number on it. Five fresh invocations, order rotated, requests per core-second of
proxy CPU:

| case | median | spread |
|---|---|---|
| `stock` | **47,084** | 5.8% |
| `affinity` (the harness's tuning) | 33,476 | 5.0% |
| `baseline` (XPS off) | 27,851 | 11.2% |

`stock -> affinity` is **-28.9%**, and **-25.5%** recomputed against whole
worker-core jiffies so that softirq sits inside the denominator; the ranges do
not overlap across ten samples each. Both cases keep 100% of receive softirq on
the worker cores and spend a median 10 jiffies on cores the proxy cannot use, so
this is not the CPU-budget confound — that one belongs to `baseline`, which puts
only 48.2% on the worker cores.

The mechanism follows directly from the mirror above. `net_rx` invocations per
repeat: `stock` 837,423 against `affinity` 2,528,450, three times fewer for
comparable throughput. Pinning sixteen queues onto eight cores gives every queue
half the traffic and half the NAPI batching, while at `stock` the proxy's own
core mask already confines transmit to eight queues, receive mirrors onto those
eight, and the driver's 1:1 IRQ hints put them on the worker cores. **The
locality the tuning exists to create is already there by default, and the tuning
pays for it by halving the batching.** *(Third rental, same day: the textbook
configuration itself — eight queues, 1:1 — measures the same as `stock`, and
`q8 → affinity` isolates the queue split at −31.3%. See
`docs/research/2026-08-30-textbook-nic-tuning-on-virtio-net.md`.)*

### What is still not established

Everything in §E. Nothing here identifies the backend as `tun`/`tap` +
`vhost-net` rather than vhost-user, vDPA or hardware; the observed behaviour
matches what the Linux `tun` implementation would produce, which is "not
refuted", never "confirmed". The flow table's TTL and capacity remain unmeasured,
and one instance type in one region is one data point.

## Sources

**Specification**
- OASIS, *Virtual I/O Device (VIRTIO) Version 1.3*, CSD01 — §5.1.3, §5.1.6.4.3,
  §5.1.6.5.5, §5.1.6.5.6, §5.1.6.5.6.4, §5.1.6.5.7.
  <https://docs.oasis-open.org/virtio/virtio/v1.3/csd01/virtio-v1.3-csd01.html>
- OASIS, *VIRTIO Version 1.2*, CSD01 — same section numbering.
  <https://docs.oasis-open.org/virtio/virtio/v1.2/csd01/virtio-v1.2-csd01.html>
- OASIS, *VIRTIO Version 1.1*, CSPRD01 — checked for absence of RSS.
  <https://docs.oasis-open.org/virtio/virtio/v1.1/csprd01/virtio-v1.1-csprd01.html>
- `oasis-tcs/virtio-spec`, `device-types/net/description.tex` (working draft).

**Linux v6.12** — all read from
`https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/plain/<path>?h=v6.12`
- `drivers/net/virtio_net.c`, `drivers/net/tun.c`, `drivers/vhost/net.c`,
  `drivers/virtio/virtio_pci_common.c`, `drivers/virtio/virtio.c`,
  `net/core/dev.c`, `net/ethtool/ioctl.c`, `net/ethtool/rss.c`,
  `include/uapi/linux/virtio_net.h`, `include/linux/virtio.h`,
  `include/linux/virtio_config.h`, `include/net/sock.h`.
- Commit history: <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/log/drivers/net/virtio_net.c>

**QEMU** — `hw/net/virtio-net.c` at tag `v9.1.0` and at `master`.

**ethtool userspace** — `common.c`, `ethtool.c`, `netlink/rss.c` from
<https://git.kernel.org/pub/scm/network/ethtool/ethtool.git/>

**Other VMMs** — `cloud-hypervisor/virtio-devices/src/net.rs` (`main`),
`firecracker/src/vmm/src/devices/virtio/net/device.rs` (`main`).

**Vendor** — Akamai TechDocs, "Manage configuration profiles on a Linode"
(first-party; establishes only that the paravirtualised network device is VirtIO
Net and the fully-virtualised one is e1000).
<https://techdocs.akamai.com/cloud-computing/docs/manage-configuration-profiles-on-a-compute-instance>

No blog posts, forum answers, or secondary summaries were used.
