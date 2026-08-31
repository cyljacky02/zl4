# The textbook (RSS/RPS/RFS/XPS) against a virtio-net guest without RSS

Research note, 2026-08-30. Question: the conventional Linux networking advice is
to use RSS, RPS, RFS and XPS so that every CPU takes a balanced share of the
receive interrupts and the protocol work. Our second rental measured the
opposite: the NIC exactly as the driver leaves it at boot (`stock`) delivered
47,084 requests per proxy core-second, and the harness's tuning (`affinity`:
all sixteen queues' IRQs pinned two-per-core onto the eight worker cores, XPS
`tx-k → cpu k%8`) delivered 33,476, with three times as many `NET_RX` softirq
invocations for comparable throughput. What, in the *current* kernel source, is
the actual difference between stock and each of those "optimisations"? And is
the sign of the result an artefact of running on a KVM guest with virtio-net
rather than on a physical NIC?

Everything below is sourced from the Linux tree at master commit
`08dbfad3f5040f5bdb6c529da20d6d4e81fefd72` (2026-08-29; cited as
`path:line`, "master @ 08dbfad3"), from v6.12 where it differs (the guest runs
6.12.88), from the OASIS virtio 1.3 specification, from the kernel's own KVM
documentation, and from Red Hat's RHEL 6 *Performance Tuning Guide* — the
latter as the statement of the conventional advice, not as a description of any
current kernel. Statements about **this particular instance** are marked as
inference and kept in their own section. The measured facts come from
`docs/research/2026-08-30-virtio-net-receive-steering-without-rss.md`
§"What the second rental measured" and
`docs/research/data/2026-08-30-steering/README.md`; they are not re-derived
here. That note's §1–§5 (why `VIRTIO_NET_F_RSS` is absent, how `tun` mirrors the
transmit queue, how XPS picks the transmit queue) are cross-referenced, not
restated.

---

> **Measured 2026-08-30, third rental, after this note was written.** The
> textbook configuration itself, RPS, RFS and software interrupt coalescing
> were each run against `stock` at the second rental's load point, and then
> `stock`, `affinity`, the textbook and RPS were run up to saturation. The
> predictions below held where they were tested, with one nuance on
> coalescing and two per-queue limits under load that nothing below
> foresees — a delivery-rate ceiling per queue, and the transmit-mirror's
> 4,096-flow table; the numbers and the raw logs are in
> [What the third rental measured](#what-the-third-rental-measured-2026-08-30)
> at the end and in `docs/research/data/2026-08-30-textbook/`.

## Bottom line

**1. Why `stock` beat the harness's tuning.** The harness's `tune` is neither
the textbook nor the boot state. It left sixteen queue pairs in place and mapped
them 2:1 onto eight cores, so each worker core's XPS entry named two transmit
queues; `__get_xps_queue_idx` then hashes each core's flows across both
(`net/core/dev.c:4657-4661`), receive mirrors the split (existing note §2.3),
and every receive queue sees half the arrival rate it would have at 1:1. On this
device that halves the number of packets per NAPI poll, because nothing else
sets it: the host offers neither `VIRTIO_NET_F_NOTF_COAL` nor
`VIRTIO_NET_F_VQ_NOTF_COAL`, the driver refuses any microsecond coalescing
without them (`drivers/net/virtio_net.c:5361-5373`), and every completed poll
re-arms the virtqueue to interrupt on the *very next* used buffer
(`drivers/virtio/virtio_ring.c:1109-1131`). Packets per poll is therefore set
only by how many arrive during interrupt latency plus poll time — proportional
to the per-queue arrival rate — so spreading a fixed stream over twice the
queues buys twice the polls, re-arms, interrupts and kicks. Meanwhile the
locality the tuning exists to create was already there at boot: automatic
receive steering returns a flow on the queue it was transmitted on, the driver
installs a 1:1 XPS map and a 1:1 IRQ hint (`virtio_net.c:3975-4014`), and the
proxy's own core mask confines transmit — hence receive — to the eight worker
cores. The tuning bought nothing and paid for it in batching. That is a
code-level account of the −28.9%; the exact multiplier (3x softirq entries for
a 2x queue split) is not fully explained by it, and is left as measured.
*(Third rental: 2.8x in hardware interrupts — 6.8 packets per interrupt against
2.4 — and the self-clocked arithmetic of §4.5, with the poll's own duration in
the turnaround, is consistent with it: a two-parameter fit to those two points
that then lands within 10% of a third. Not refuted, not demonstrated. See the
measured section.)*

**2. What each mechanism is on the current kernel, and which apply here.**

| Mechanism | What it is (master @ 08dbfad3) | On this device |
|---|---|---|
| RSS | The *device* hashes the 4-tuple into an indirection table and picks the receive queue; independent of where the application runs (virtio 1.3 §5.1.6.5.7.3; `Documentation/networking/scaling.rst:38-44`). | Not offered: `RSS(60)=0`, `HASH_REPORT(57)=0`. The receive queue is the transmit queue of the flow (§6 below). |
| RPS | Software: after GRO, `get_rps_cpu` computes a flow hash — in software if the device reported none — and enqueues the packet on another CPU's backlog, waking it with an IPI (`dev.c:5163-5247`, `5429-5477`, `5340-5363`, `6663-6674`). Off unless `rps_cpus` or `rps_default_mask` is set; the kernel's own doc calls it "probably redundant and unnecessary" when there is a hardware queue per CPU (`scaling.rst:244-246`). | Off at stock (`rps_cpus=0000`, default mask empty). If enabled, every packet pays a software flow dissection because virtio sets `skb->hash` only with `HASH_REPORT` (`virtio_net.c:2507-2508`). |
| RFS | Software: `inet_recvmsg` records the calling CPU per flow (`include/net/rps.h:88-106`, `net/ipv4/af_inet.c:891`); `get_rps_cpu` steers to it. **A packet that already arrived on the recorded CPU is still queued to that CPU's backlog** and processed in a second NAPI pass (`dev.c:5240-5244`, `6452-6459`, `5362`) — no IPI, but not free. | Never configured. Under transmit-mirroring the recorded CPU *is* the interrupting CPU, so RFS can only add the detour. |
| Accelerated RFS | RFS plus `ndo_rx_flow_steer`, which programs a hardware flow filter; requires driver support and `ethtool -K ntuple on` (`include/linux/netdevice.h:1580-1585`, `dev.c:5109-5111`, `scaling.rst:455-460`). | Structurally unavailable: `virtio_net.c` defines no `ndo_rx_flow_steer` in either tree (§1). |
| XPS | Per-CPU transmit-queue map, consulted by `netdev_pick_tx` (`dev.c:4744-4767`). The driver installs one at boot, one queue per CPU when queues ≥ CPUs (`virtio_net.c:3989-4008`). | Present at boot. The only knob that also selects the *receive* queue here, because receive mirrors transmit. |
| IRQ affinity | The driver hints each queue pair's MSI-X vector to the same CPUs as its XPS entry (`virtio_net.c:4006-4007`, `drivers/virtio/virtio_pci_common.c:559-581`). Re-run only when the channel count actually changes — the skip is in the ethtool core, not the driver (`net/ethtool/channels.c:134`, `net/ethtool/ioctl.c:2279-2283`). | 1:1 at boot. `ethtool -L combined 16` on an interface already at 16 never reaches the driver. |
| Interrupt moderation | On a physical NIC: hardware timers (`ethtool -c rx-usecs`) and DIM, which *raise* the delay as the per-queue rate falls (`lib/dim/net_dim.c:15-28`; mlx5 on by default, `en_main.c:5404-5405`; ixgbe dynamic by default, `ixgbe_main.c:7049-7051`). | None: `NOTF_COAL(53)=0`, `VQ_NOTF_COAL(52)=0`; `ethtool -c` shows the driver's hard-coded no-coalescing report (`virtio_net.c:5452-5456`). Batching is self-clocked by poll turnaround. |

**3. Is it because it is virtio?** For the *sign* of the result, yes, on three
counts that are specific to this device: aRFS does not exist for it; there is
no interrupt moderation without a feature bit the host does not offer, so
per-queue batching collapses when a fixed stream is split; and automatic
receive steering hands out application-to-interrupt locality for free, which on
an RSS device has to be built by hand (aRFS, ntuple, `SO_INCOMING_CPU` /
`SO_ATTACH_REUSEPORT_CBPF`, `xps_rxqs`). For the RPS and RFS parts, no: their
costs — a software hash, a backlog detour, an IPI — are the same on any NIC, and
the kernel's own documentation has said since 2.6.35 that RPS is redundant when
each CPU already owns a receive queue. On a physical RSS NIC, `stock` would
*not* have had the locality, so the tuning (or aRFS) would have had something to
buy, and hardware moderation would have made a 2:1 mapping far cheaper. The
same experiment there would plausibly have the opposite sign; that is untested
and stated as inference.

---

## 1. Accelerated RFS is structurally unavailable on virtio-net

### 1.1 What the sources establish

The hook is an optional `net_device_ops` member, compiled only with
`CONFIG_RFS_ACCEL`:

```c
/* include/linux/netdevice.h:1580-1585 (master @ 08dbfad3) */
#ifdef CONFIG_RFS_ACCEL
	int			(*ndo_rx_flow_steer)(struct net_device *dev,
						     const struct sk_buff *skb,
						     u16 rxq_index,
						     u32 flow_id);
#endif
```

with the documented contract two hundred lines earlier:

```c
/* include/linux/netdevice.h:1288-1293 */
 *	RFS acceleration.
 * int (*ndo_rx_flow_steer)(struct net_device *dev, const struct sk_buff *skb,
 *			    u16 rxq_index, u32 flow_id);
 *	Set hardware filter for RFS.  rxq_index is the target queue index;
 *	flow_id is a flow ID to be passed to rps_may_expire_flow() later.
 *	Return the filter ID on success, or a negative error code.
```

and the companion field `rx_cpu_rmap` (`netdevice.h:2412-2414`), whose comment
says it "must only be set if the ndo_rx_flow_steer operation is defined"
(`netdevice.h:1996-1997`). The stack calls the hook from `set_rps_cpu`, and only
if the reverse map exists and ntuple filtering is on:

```c
/* net/core/dev.c:5108-5111, 5136-5137 */
		/* Should we steer this flow to a different hardware queue? */
		if (!skb_rx_queue_recorded(skb) || !dev->rx_cpu_rmap ||
		    !(dev->features & NETIF_F_NTUPLE))
			goto out;
		...
		rc = dev->netdev_ops->ndo_rx_flow_steer(dev, skb,
							rxq_index, flow_id);
```

`drivers/net/virtio_net.c` contains no `ndo_rx_flow_steer`, no `rx_cpu_rmap`,
and no `NETIF_F_NTUPLE`: a search for `flow_steer`, `ntuple` or `rfs` returns
nothing in either tree. Its ops table (`virtnet_netdev`, `virtio_net.c:6258-6275`
master; `:5874` v6.12) lists `ndo_open` … `ndo_tx_timeout` and stops. The
v6.12 declaration of the hook is the same (`netdevice.h:1482-1487`).

Drivers that do implement it, confirmed by grep at the same commit:

| driver | ops table entry | implementation |
|---|---|---|
| mlx5 | `drivers/net/ethernet/mellanox/mlx5/core/en_main.c:5347` `.ndo_rx_flow_steer = mlx5e_rx_flow_steer` | `en_arfs.c:730` |
| bnxt | `drivers/net/ethernet/broadcom/bnxt/bnxt.c:16193` `.ndo_rx_flow_steer = bnxt_rx_flow_steer` | `bnxt.c:15916` |
| ice | `drivers/net/ethernet/intel/ice/ice_main.c:9817` `.ndo_rx_flow_steer = ice_rx_flow_steer` | `ice_arfs.c` |
| sfc | `drivers/net/ethernet/sfc/efx.c:594` `.ndo_rx_flow_steer = efx_filter_rfs` | `rx_common.c:898` |

(ixgbe is a useful contrast: it has no `ndo_rx_flow_steer` either and instead
samples transmitted SYNs into its own Flow Director tables, `ixgbe_atr`,
`ixgbe_main.c:9118` — a different mechanism, not aRFS.)

The kernel documentation states the requirement in the same terms:

> Accelerated RFS is only available if the kernel is compiled with
> CONFIG_RFS_ACCEL and support is provided by the NIC device and driver.
> It also requires that ntuple filtering is enabled via ethtool. The map
> of CPU to queues is automatically deduced from the IRQ affinities
> configured for each receive queue by the driver, so no additional
> configuration should be necessary.
> — `Documentation/networking/scaling.rst:455-460`

### 1.2 For our instance

`ethtool -K eth0 ntuple on` would fail (no `NETIF_F_NTUPLE`), and even with
`rps_sock_flow_entries` and `rps_flow_cnt` set, `set_rps_cpu` takes the
`goto out` at `dev.c:5109-5111` on every call. There is no configuration of
this guest that reaches hardware flow steering. The textbook's "use aRFS
wherever RFS is appropriate and the NIC supports it" (§8 below) has no object
here.

---

## 2. RPS: what it costs when enabled, and when the kernel says it is redundant

### 2.1 The path is gated on a static key that is off unless configured

```c
/* net/core/dev.c:5051-5054 */
struct static_key_false rps_needed __read_mostly;
EXPORT_SYMBOL(rps_needed);
struct static_key_false rfs_needed __read_mostly;
EXPORT_SYMBOL(rfs_needed);
```

`rps_needed` is incremented when a non-empty `rps_cpus` map is installed on any
queue (`net/core/net-sysfs.c:1005` in `netdev_rx_queue_set_rps_mask`, reached
from `store_rps_map`, `net-sysfs.c:1027-1052`) and when
`rps_sock_flow_entries` is set (`net/core/sysctl_net_core.c:197-198`, which
increments both `rps_needed` and `rfs_needed`). With the key off, the receive
path does not call `get_rps_cpu` at all.

virtio-net hands packets to GRO (`napi_gro_receive`, `virtio_net.c:2533`);
GRO flushes them up through `gro_normal_list` →
`netif_receive_skb_list_internal` (`include/net/gro.h:519-526`), which is where
RPS is consulted:

```c
/* net/core/dev.c:6482-6497, netif_receive_skb_list_internal() */
	rcu_read_lock();
#ifdef CONFIG_RPS
	if (static_branch_unlikely(&rps_needed)) {
		list_for_each_entry_safe(skb, next, head, list) {
			struct rps_dev_flow voidflow, *rflow = &voidflow;
			int cpu = get_rps_cpu(skb->dev, skb, &rflow);

			if (cpu >= 0) {
				/* Will be handled, remove from list */
				skb_list_del_init(skb);
				enqueue_to_backlog(skb, cpu, &rflow->last_qtail);
			}
		}
	}
#endif
	__netif_receive_skb_list(head);
```

(`netif_receive_skb_internal`, `dev.c:6441-6466`, is the single-skb twin.)
Note the condition: `cpu >= 0`, not `cpu != this_cpu`. That matters for RFS
(§3.3).

### 2.2 `get_rps_cpu` computes a flow hash — in software when the device reports none

```c
/* net/core/dev.c:5186-5196, get_rps_cpu() */
	/* Avoid computing hash if RFS/RPS is not active for this rxqueue */

	q_tag_ptr = READ_ONCE(rxqueue->rps_flow_table);
	map = rcu_dereference(rxqueue->rps_map);
	if (!q_tag_ptr && !map)
		goto done;

	skb_reset_network_header(skb);
	hash = skb_get_hash(skb);
	if (!hash)
		goto done;
```

`skb_get_hash` uses a hardware hash if one was stamped on the skb and
otherwise dissects the headers:

```c
/* include/linux/skbuff.h:1660-1666 */
static inline __u32 skb_get_hash(struct sk_buff *skb)
{
	if (!skb->l4_hash && !skb->sw_hash)
		__skb_get_hash_net(NULL, skb);

	return skb->hash;
}
```

```c
/* net/core/flow_dissector.c:1896-1912 */
void __skb_get_hash_net(const struct net *net, struct sk_buff *skb)
{
	struct flow_keys keys;
	u32 hash;

	memset(&keys, 0, sizeof(keys));

	__skb_flow_dissect(net, skb, &flow_keys_dissector,
			   &keys, NULL, 0, 0, 0,
			   FLOW_DISSECTOR_F_STOP_AT_FLOW_LABEL);

	__flow_hash_secret_init();

	hash = __flow_hash_from_keys(&keys, &hashrnd);

	__skb_set_sw_hash(skb, hash, flow_keys_have_l4(&keys));
}
```

virtio-net stamps `skb->hash` in exactly one place, and only when the device
negotiated hash reporting:

```c
/* drivers/net/virtio_net.c:2500-2508, virtnet_receive_done() */
	hdr = skb_vnet_common_hdr(skb);
	if (dev->features & NETIF_F_RXHASH && vi->has_rss_hash_report)
		virtio_skb_set_hash(&hdr->hash_v1_hdr, skb);
```

`has_rss_hash_report` is set at `virtio_net.c:6879` only if
`VIRTIO_NET_F_HASH_REPORT` was negotiated (v6.12: the same condition at
`:2363`). On a device with `HASH_REPORT(57)=0`, every packet that enters RPS or
RFS pays `__skb_flow_dissect` — an Ethernet/IP/TCP header walk — before any
steering decision is made. (`scaling.rst:198-206` describes the hardware-hash
case as the norm: "Capable hardware can pass the hash in the receive
descriptor for the packet".)

### 2.3 A redirected packet goes through the remote backlog and is signalled by an IPI

```c
/* net/core/dev.c:5441-5463, enqueue_to_backlog() */
	sd = &per_cpu(softnet_data, cpu);
	...
	backlog_lock_irq_save(sd, &flags);
	qlen = skb_queue_len(&sd->input_pkt_queue);
	if (likely(qlen <= max_backlog)) {
		...
		if (!qlen) {
			/* Schedule NAPI for backlog device. We can use
			 * non atomic operation as we own the queue lock.
			 */
			if (!__test_and_set_bit(NAPI_STATE_SCHED,
						&sd->backlog.state))
				napi_schedule_rps(sd);
		}
		__skb_queue_tail(&sd->input_pkt_queue, skb);
```

`backlog_lock_irq_save` takes the target CPU's `input_pkt_queue.lock` when
`CONFIG_RPS` is on (`dev.c:231-239`) — a cross-CPU cache line on every packet.
`napi_schedule_rps` distinguishes the two cases:

```c
/* net/core/dev.c:5340-5363 */
static void napi_schedule_rps(struct softnet_data *sd)
{
	struct softnet_data *mysd = this_cpu_ptr(&softnet_data);

#ifdef CONFIG_RPS
	if (sd != mysd) {
		if (use_backlog_threads()) {
			__napi_schedule_irqoff(&sd->backlog);
			return;
		}

		sd->rps_ipi_next = mysd->rps_ipi_list;
		mysd->rps_ipi_list = sd;
		...
		return;
	}
#endif /* CONFIG_RPS */
	__napi_schedule_irqoff(&mysd->backlog);
}
```

Remote targets are linked into `rps_ipi_list`; the IPIs are sent at the end of
`net_rx_action` (`dev.c:8031`) or from `process_backlog` (`dev.c:6717`) via
`net_rps_action_and_irq_enable` — "Send pending IPI's to kick RPS processing on
remote cpus" (`dev.c:6690`) — which calls:

```c
/* net/core/dev.c:6663-6674 */
static void net_rps_send_ipi(struct softnet_data *remsd)
{
#ifdef CONFIG_RPS
	while (remsd) {
		struct softnet_data *next = remsd->rps_ipi_next;

		if (cpu_online(remsd->cpu))
			smp_call_function_single_async(remsd->cpu, &remsd->csd);
		remsd = next;
	}
#endif
}
```

The IPI handler is `rps_trigger_softirq` (`dev.c:5310-5318`, "Called from
hardirq (IPI) context"), which schedules the remote backlog NAPI; the packets
are then processed there by `process_backlog` (`dev.c:6706-6760`) with a weight
of `dev_rx_weight` = 64 (`net/core/hotdata.c:22`). Two consequences follow from
the code: the IPI is sent only when the remote backlog was empty and unscheduled
(`if (!qlen)` and the `NAPI_STATE_SCHED` test), so it is at most one per remote
CPU per `net_rx_action` round rather than one per packet; and the remote CPU's
protocol processing is a second NAPI pass, separate from the driver's poll.

**An IPI from a KVM guest.** On a KVM guest the Linux APIC's `send_IPI_mask`
is replaced by a paravirtual hypercall when the host advertises it:

```c
/* arch/x86/kernel/kvm.c:496-500, 638-642 */
static bool pv_ipi_supported(void)
{
	return (kvm_para_has_feature(KVM_FEATURE_PV_SEND_IPI) &&
	       (num_possible_cpus() != 1));
}
...
static __init void kvm_setup_pv_ipi(void)
{
	apic_update_callback(send_IPI_mask, kvm_send_ipi_mask);
	apic_update_callback(send_IPI_mask_allbutself, kvm_send_ipi_mask_allbutself);
```

`__send_ipi_mask` issues `kvm_hypercall4(KVM_HC_SEND_IPI, …)` (`kvm.c:549`,
`:560`); "KVM Hypercalls have a three-byte sequence of either the vmcall or the
vmmcall instruction" (`Documentation/virt/kvm/x86/hypercalls.rst:8-9`; the
hypercall is documented at `:140-154`, feature bit `KVM_FEATURE_PV_SEND_IPI` at
`Documentation/virt/kvm/x86/cpuid.rst:77-79`). A hypercall is by definition a
trap into the hypervisor, i.e. a VM exit on the sending vCPU (that is what
`VMCALL` does; Intel SDM Vol. 3, "VMCALL — Call to VM Monitor", not fetched for
this note). Without the PV path the guest writes the x2APIC ICR, and whether
*that* exits depends on the host CPU: the kernel carries an "IPI virtualization"
feature (`arch/x86/include/asm/vmxfeatures.h:92`,
`VMX_FEATURE_IPI_VIRT "ipi_virt" Enable IPI virtualization`) enabled by KVM's
`enable_ipiv` only when APICv is active and the CPU has it
(`arch/x86/kvm/vmx/vmx.c:126`, `:4690-4694`, `:8769-8770`). **Inference:** the
existence of a dedicated feature to virtualise IPIs is the strongest in-tree
indication that, absent it, a guest IPI is a VM exit; we cannot see what the
Linode host has. Either way, each RPS wake-up of a remote core costs the
sending core a hypervisor round trip that a bare-metal IPI does not.

### 2.4 The default is off

```c
/* net/core/sysctl_net_core.c:683-688 */
	{
		.procname	= "rps_default_mask",
		.data		= &init_net,
		.mode		= 0644,
		.proc_handler	= rps_default_mask_sysctl
	},
```

New receive queues copy it only if it is non-empty:

```c
/* net/core/net-sysfs.c:1199-1201, rx_queue_default_mask() */
	rps_default_mask = dev_net(dev)->core.rps_default_mask;
	if (rps_default_mask && !cpumask_empty(rps_default_mask))
		res = netdev_rx_queue_set_rps_mask(queue, rps_default_mask);
```

> rps_default_mask — The default RPS CPU mask used on newly created network
> devices. An empty mask means RPS disabled by default.
> — `Documentation/admin-guide/sysctl/net.rst:234-238`

> This file implements a bitmap of CPUs. RPS is disabled when it is zero
> (the default), in which case packets are processed on the interrupting
> CPU.
> — `scaling.rst:229-231`

Our `rps_cpus=0000` on every queue at boot is that default, so `stock` never
takes the `rps_needed` branch.

### 2.5 The kernel's own advice on when to use it

Verbatim, `Documentation/networking/scaling.rst:235-249` (identical in v6.12):

> Suggested Configuration
> ~~~~~~~~~~~~~~~~~~~~~~~
>
> For a single queue device, a typical RPS configuration would be to set
> the rps_cpus to the CPUs in the same memory domain of the interrupting
> CPU. If NUMA locality is not an issue, this could also be all CPUs in
> the system. At high interrupt rate, it might be wise to exclude the
> interrupting CPU from the map since that already performs much work.
>
> For a multi-queue system, if RSS is configured so that a hardware
> receive queue is mapped to each CPU, then RPS is probably redundant
> and unnecessary. If there are fewer hardware queues than CPUs, then
> RPS might be beneficial if the rps_cpus for each queue are the ones that
> share the same memory domain as the interrupting CPU for that queue.

And the same document's description of what RPS adds, `scaling.rst:186-191`:

> RPS has some advantages over RSS:
>
> 1) it can be used with any NIC
> 2) software filters can easily be added to hash over new protocols
> 3) it does not increase hardware device interrupt rate (although it does
>    introduce inter-processor interrupts (IPIs))

### 2.6 For our instance

The precondition of the "redundant" sentence holds by a different route than
the one it names: not RSS, but transmit-mirroring plus a 1:1 XPS map, gives
each worker core its own receive queue. Enabling RPS on this guest would add,
per packet, a software header dissection (§2.2), a lock on some CPU's backlog
queue and a second NAPI pass (§2.3); if `rps_cpus` for queue `k` names any CPU
other than `k`, it also *removes* the locality that the mirror provides, and
wakes the other core with a hypercall. That is why RPS is expected to cost
rather than pay here, and it is a prediction, not a measurement.

---

## 3. RFS: recording, steering, and the local-CPU case

### 3.1 Recording the application's CPU

```c
/* include/net/rps.h:88-106 (master @ 08dbfad3) */
static inline void _sock_rps_record_flow(const struct sock *sk)
{
	/* Reading sk->sk_rxhash might incur an expensive cache line
	 * miss.
	 *
	 * TCP_ESTABLISHED does cover almost all states where RFS
	 * might be useful, and is cheaper [1] than testing :
	 *	IPv4: inet_sk(sk)->inet_daddr
	 *	IPv6: ipv6_addr_any(&sk->sk_v6_daddr)
	 * OR	an additional socket flag
	 * [1] : sk_state and sk_prot are in the same cache line.
	 */
	if (sk->sk_state == TCP_ESTABLISHED) {
		/* This READ_ONCE() is paired with the WRITE_ONCE()
		 * from sock_rps_save_rxhash() and sock_rps_reset_rxhash().
		 */
		_sock_rps_record_flow_hash(READ_ONCE(sk->sk_rxhash));
	}
}
```

wrapped by `sock_rps_record_flow` (`rps.h:149-157`), which returns immediately
unless the `rfs_needed` static key is on (`rfs_is_needed`, `rps.h:130-137`).
The record itself writes the flow hash's high bits and the current CPU number
into the global table (`rps_record_sock_flow`, `rps.h:58-73`:
`val |= raw_smp_processor_id()`). `sk_rxhash` is the hash of the last received
segment, saved on the TCP fast path (`net/ipv4/tcp_ipv4.c:1844`
`sock_rps_save_rxhash(sk, skb)`; `include/net/sock.h:1205-1215`).

At v6.12 these helpers are already in `include/net/rps.h` (`:101-121`, the
`TCP_ESTABLISHED` test at `:115`), not in `sock.h`; master only split them into
`_sock_rps_*` inner functions behind the `rfs_is_needed()` wrapper.

### 3.2 Where it is called from

```c
/* net/ipv4/af_inet.c:884-897 */
int inet_recvmsg(struct socket *sock, struct msghdr *msg, size_t size,
		 int flags)
{
	struct sock *sk = sock->sk;
	const struct proto *prot;

	if (likely(!(flags & MSG_ERRQUEUE)))
		sock_rps_record_flow(sk);

	prot = READ_ONCE(sk->sk_prot);
	return INDIRECT_CALL_2(prot->recvmsg, tcp_recvmsg, udp_recvmsg,
			       sk, msg, size, flags);
}
```

Also from `inet_send_prepare` (`af_inet.c:846`) and `__inet_accept`
(`af_inet.c:768`). `sock_recvmsg` (`net/socket.c:1169-1175`) reaches it via
`sock_recvmsg_nosec` → `sock->ops->recvmsg` = `inet_recvmsg`
(`socket.c:1148-1158`). io_uring's receive opcodes call the same entry point:
`io_recv` (`io_uring/net.c:1179`) calls `sock_recvmsg(sock, &kmsg->msg, flags)`
at `:1232`, and `io_recvmsg` (`:1020`) at `:982`. So a proxy driving its sockets
through io_uring records flows exactly as a `read(2)` server does: the CPU
recorded is whichever CPU the submitting task (or io-wq worker) ran
`sock_recvmsg` on.

### 3.3 Steering, and what happens when the recorded CPU is the interrupting one

```c
/* net/core/dev.c:5216-5244, get_rps_cpu(), RFS branch */
		flow_id = rfs_slot(hash, q_tag_ptr);
		flow_table = rps_tag_to_table(q_tag_ptr);
		rflow = flow_table + flow_id;
		tcpu = rflow->cpu;
		...
		if (unlikely(tcpu != next_cpu) &&
		    (tcpu >= nr_cpu_ids || !cpu_online(tcpu) ||
		     ((int)(READ_ONCE(per_cpu(softnet_data, tcpu).input_queue_head) -
		      rflow->last_qtail)) >= 0)) {
			tcpu = next_cpu;
			rflow = set_rps_cpu(dev, skb, rflow, next_cpu, hash);
		}

		if (tcpu < nr_cpu_ids && cpu_online(tcpu)) {
			*rflowp = rflow;
			cpu = tcpu;
			goto done;
		}
```

There is no comparison against `smp_processor_id()`. If the flow table says
"CPU 3" and the packet arrived on CPU 3, `get_rps_cpu` returns 3, the caller
sees `cpu >= 0` (§2.1) and calls `enqueue_to_backlog(skb, 3, …)`. In
`napi_schedule_rps` the `sd != mysd` test is false, so no IPI is sent — the
packet is queued to the *local* backlog and `__napi_schedule_irqoff(&mysd->backlog)`
(`dev.c:5362`) schedules `process_backlog` on the same CPU. The packet is
processed on the right core, but only after the driver's NAPI poll returns and
the backlog NAPI runs: a queue-tail, a queue-head, and a second `__netif_receive_skb`
pass per packet, on top of the software hash of §2.2. That is the cost of RFS
when it has nothing to move.

The documented goal and configuration, `scaling.rst:321-325` and `388-396`:

> The goal of RFS is to increase datacache hitrate by steering
> kernel processing of packets to the CPU where the application thread
> consuming the packet is running. RFS relies on the same RPS mechanisms
> to enqueue packets onto the backlog of another CPU and to wake up that
> CPU.

> RFS is only available if the kconfig symbol CONFIG_RPS is enabled (on
> by default for SMP). The functionality remains disabled until explicitly
> configured. The number of entries in the global flow table is set through::
>
>   /proc/sys/net/core/rps_sock_flow_entries
>
> The number of entries in the per-queue flow table are set through::
>
>   /sys/class/net/<dev>/queues/rx-<n>/rps_flow_cnt

(`scaling.rst:388-396`) with the suggested values at `scaling.rst:399-421` (65536 for
`rps_sock_flow_entries` "on a moderately loaded server", `rps_flow_cnt` =
entries / N queues; v6.12 still says 32768 and 2048 — the only RFS diff between
the two trees).

### 3.4 For our instance

Under transmit-mirroring with the driver's 1:1 map, the CPU that runs
`sock_recvmsg` for a connection is the worker's core, the worker's core is the
transmit queue, and the transmit queue is the receive queue whose interrupt
lands on that same core. The flow table would record the CPU that already
services the flow. RFS can therefore never move a packet closer than it already
is; it can only add §3.3's detour to every packet, plus §2.2's hash. Prediction
for the third rental: RFS ≤ stock, with no IPI traffic and a rise in
`/proc/net/softnet_stat` backlog activity.

---

## 4. NAPI batching: the mechanism behind the result

### 4.1 The softirq loop and its budgets

```c
/* net/core/dev.c:7968-7974, 8006-8014, net_rx_action() */
static __latent_entropy void net_rx_action(void)
{
	struct softnet_data *sd = this_cpu_ptr(&softnet_data);
	unsigned long time_limit = jiffies +
		usecs_to_jiffies(READ_ONCE(net_hotdata.netdev_budget_usecs));
	struct bpf_net_context __bpf_net_ctx, *bpf_net_ctx;
	int budget = READ_ONCE(net_hotdata.netdev_budget);
	...
		n = list_first_entry(&list, struct napi_struct, poll_list);
		budget -= napi_poll(n, &repoll);

		/* If softirq window is exhausted then punt.
		 * Allow this to run for 2 jiffies since which will allow
		 * an average latency of 1.5/HZ.
		 */
		if (unlikely(budget <= 0 ||
			     time_after_eq(jiffies, time_limit))) {
```

Defaults, `net/core/hotdata.c:14-16`: `.netdev_budget = 300`,
`.netdev_budget_usecs = 2 * USEC_PER_SEC / HZ` (2000 µs at HZ=1000, 8000 µs at
HZ=250 — a function of the kernel's `CONFIG_HZ`; the guest reports
`net.core.netdev_budget_usecs = 8000`, read off the third rental's proxy before
any run, so Debian's 6.12.88 kernel is at HZ=250 and one softirq round may run
for 8 ms). They are exposed as `net.core.netdev_budget` and
`netdev_budget_usecs` (`sysctl_net_core.c:599`, `:622`;
`Documentation/admin-guide/sysctl/net.rst:283-297`). These cap one softirq
*round*; they do not create batching. Each NAPI instance is polled with its own
weight:

```c
/* net/core/dev.c:7777, 7786-7788, 7797, __napi_poll() */
	weight = n->weight;
	...
	if (napi_is_scheduled(n)) {
		work = n->poll(n, weight);
		trace_napi_poll(n, work, weight);
	...
	if (likely(work < weight))
		return work;
```

A poll that returns fewer packets than its weight has *completed* — the driver
called `napi_complete_done` and re-enabled its interrupt; one that consumes the
full weight is put back on the list and polled again (`dev.c:7835`,
`*repoll = true`). `NAPI_POLL_WEIGHT` is 64 (`include/linux/netdevice.h:2882`);
virtio-net registers each receive queue with `napi_weight`, a module parameter
defaulting to it (`virtio_net.c:31-32`, `:6534-6536`), and each transmit queue
with the same weight when `napi_tx` is on, which it is by default
(`:34-37`, `:6537-6539`).

So the number of packets handled per interrupt is whatever the driver finds in
the ring when it polls. Nothing in the core makes a poll wait for more.

### 4.2 The virtio-net poll

The virtqueue callback schedules NAPI and masks the callback:

```c
/* drivers/net/virtio_net.c:2792-2798, 725-732 */
static void skb_recv_done(struct virtqueue *rvq)
{
	struct virtnet_info *vi = rvq->vdev->priv;
	struct receive_queue *rq = &vi->rq[vq2rxq(rvq)];

	rq->calls++;
	virtqueue_napi_schedule(&rq->napi, rvq);
}
...
static void virtqueue_napi_schedule(struct napi_struct *napi,
				    struct virtqueue *vq)
{
	if (napi_schedule_prep(napi)) {
		virtqueue_disable_cb(vq);
		__napi_schedule(napi);
	}
}
```

The poll drains up to `budget` packets, reaps the paired transmit queue, refills
the ring, and — if it drained everything — completes and re-arms:

```c
/* drivers/net/virtio_net.c:3014-3033, virtnet_poll() */
	if (budget)
		virtqueue_disable_cb(rq->vq);

	virtnet_poll_cleantx(rq, budget);

	received = virtnet_receive(rq, budget, &xdp_xmit);
	rq->packets_in_napi += received;

	if (xdp_xmit & VIRTIO_XDP_REDIR)
		xdp_do_flush();

	/* Out of packets? */
	if (received < budget) {
		napi_complete = virtqueue_napi_complete(napi, rq->vq, received);
		/* Intentionally not taking dim_lock here. This may result in a
		 * spurious net_dim call. But if that happens virtnet_rx_dim_work
		 * will not act on the scheduled work.
		 */
		if (napi_complete && rq->dim_enabled)
			virtnet_rx_dim_update(vi, rq);
	}
```

```c
/* drivers/net/virtio_net.c:734-750 */
static bool virtqueue_napi_complete(struct napi_struct *napi,
				    struct virtqueue *vq, int processed)
{
	int opaque;

	opaque = virtqueue_enable_cb_prepare(vq);
	if (napi_complete_done(napi, processed)) {
		if (unlikely(virtqueue_poll(vq, opaque)))
			virtqueue_napi_schedule(napi, vq);
		else
			return true;
	} else {
		virtqueue_disable_cb(vq);
	}

	return false;
}
```

`virtnet_receive` (`virtio_net.c:2917-2955`) refills when more than half the
ring is free (`:2931-2937`); in `virtnet_poll` the callback is masked at
`:3014-3015`, the paired transmit queue reaped at `:3017`, the ring drained at
`:3019`, and completion decided at `:3025-3033`. `virtnet_poll_cleantx` (`:2957-2983`) frees
transmit completions of the *same-index* send queue inside the receive poll —
with 1:1 pairing on cpu `k`, the receive poll on cpu `k` also reaps cpu `k`'s
transmits. (v6.12: `virtqueue_napi_complete` at `:711`, `virtnet_poll` at
`:2831`, `virtnet_receive` at `:2738`, identical logic.)

### 4.3 The re-arm asks for the very next used buffer

```c
/* drivers/virtio/virtio_ring.c:1109-1131 */
static unsigned int virtqueue_enable_cb_prepare_split(struct vring_virtqueue *vq)
{
	u16 last_used_idx;

	START_USE(vq);

	/* We optimistically turn back on interrupts, then check if there was
	 * more to do. */
	/* Depending on the VIRTIO_RING_F_EVENT_IDX feature, we need to
	 * either clear the flags bit or point the event index at the next
	 * entry. Always do both to keep code simple. */
	if (vq->split.avail_flags_shadow & VRING_AVAIL_F_NO_INTERRUPT) {
		vq->split.avail_flags_shadow &= ~VRING_AVAIL_F_NO_INTERRUPT;
		if (!vq->event)
			vq->split.vring.avail->flags =
				cpu_to_virtio16(vq->vq.vdev,
						vq->split.avail_flags_shadow);
	}
	vring_used_event(&vq->split.vring) = cpu_to_virtio16(vq->vq.vdev,
			last_used_idx = vq->last_used_idx);
	END_USE(vq);
	return last_used_idx;
}
```

With `VIRTIO_RING_F_EVENT_IDX`, `used_event` is set to the index the driver has
already consumed up to, so the device's `vring_need_event(used_event, new, old)`
(`include/uapi/linux/virtio_ring.h:219-227`) is true as soon as it completes
one more buffer. `virtqueue_poll` (`virtio_ring.c:3187-3197` →
`virtqueue_poll_split`, `:945-949`) closes the race between draining and
re-arming: if the used index moved in between, NAPI is rescheduled instead of
sleeping. Interrupts arrive through `vring_interrupt`
(`virtio_ring.c:3280-3306`) → the callback of §4.2. The packed-ring variants
(`virtqueue_enable_cb_prepare_packed`, `:2273`) behave the same. (v6.12:
`virtqueue_enable_cb_prepare_split` at `:905`, `virtqueue_poll` at `:2483`,
`vring_interrupt` at `:2570`.)

On the host side, for a `vhost-net` backend (not established for Linode —
existing note §2.5 and §E), the decision to raise the interrupt is the same
function of the same index:

```c
/* drivers/vhost/vhost.c:3175-3188, vhost_notify(); 3191-3196, vhost_signal() */
	old = vq->signalled_used;
	v = vq->signalled_used_valid;
	new = vq->signalled_used = vq->last_used_idx;
	...
	return vring_need_event(vhost16_to_cpu(vq, event), new, old);
}

/* This actually signals the guest, using eventfd. */
void vhost_signal(struct vhost_dev *dev, struct vhost_virtqueue *vq)
{
	/* Signal the Guest tell them we used something up. */
	if (vq->call_ctx.ctx && vhost_notify(dev, vq))
		eventfd_signal(vq->call_ctx.ctx);
}
```

`handle_rx` signals after every `VHOST_NET_BATCH` (64) buffers and at the end of
its pass (`drivers/vhost/net.c:105`, `:1287-1290`, `:1302`). Neither side
carries a timer.

### 4.4 No moderation without a feature bit the host did not offer

```c
/* drivers/net/virtio_net.c:5361-5373 */
static int virtnet_coal_params_supported(struct ethtool_coalesce *ec)
{
	/* usecs coalescing is supported only if VIRTIO_NET_F_NOTF_COAL
	 * or VIRTIO_NET_F_VQ_NOTF_COAL feature is negotiated.
	 */
	if (ec->rx_coalesce_usecs || ec->tx_coalesce_usecs)
		return -EOPNOTSUPP;

	if (ec->tx_max_coalesced_frames > 1 ||
	    ec->rx_max_coalesced_frames != 1)
		return -EINVAL;

	return 0;
}
```

```c
/* drivers/net/virtio_net.c:5414-5417, virtnet_set_coalesce() */
	if (virtio_has_feature(vi->vdev, VIRTIO_NET_F_NOTF_COAL))
		ret = virtnet_send_notf_coal_cmds(vi, ec);
	else
		ret = virtnet_coal_params_supported(ec);
```

```c
/* drivers/net/virtio_net.c:5452-5456, virtnet_get_coalesce() */
	} else {
		ec->rx_max_coalesced_frames = 1;

		if (vi->sq[0].napi.weight)
			ec->tx_max_coalesced_frames = 1;
	}
```

The last block is what `ethtool -c` printed on our guest (`rx-usecs 0`,
`rx-frames 1`, `Adaptive RX off`): a constant, not a setting. Adaptive
moderation (netdim) is gated one bit further:

```c
/* drivers/net/virtio_net.c:5193-5202, virtnet_send_rx_notf_coal_cmds() */
	bool rx_ctrl_dim_on = !!ec->use_adaptive_rx_coalesce;
	...
	if (rx_ctrl_dim_on && !virtio_has_feature(vi->vdev, VIRTIO_NET_F_VQ_NOTF_COAL))
		return -EOPNOTSUPP;
```

`virtnet_rx_dim_work` (`:5330-5358`) applies the DIM library's chosen profile by
sending `virtnet_send_rx_ctrl_coal_vq_cmd` (`:4088-4106`), which returns
`-EOPNOTSUPP` without `VIRTIO_NET_F_VQ_NOTF_COAL` (`:4094-4095`); the DIM state
is initialised at probe only inside
`if (virtio_has_feature(vi->vdev, VIRTIO_NET_F_VQ_NOTF_COAL))` (`:6991-6999`).
The feature bits are 52 and 53 (`include/uapi/linux/virtio_net.h:60-61`); our
guest negotiated neither. (v6.12 has the same gates: `:4874`, `:5011`, `:5042`,
`:5069`.)

### 4.5 What this makes of "packets per poll"

Put §4.1–§4.4 together for a queue on this device: the driver polls, drains the
ring, refills, re-arms for the next used buffer, and returns. The next interrupt
fires when the next buffer is used. The number of packets it then finds is the
number that arrived during the interrupt's delivery latency plus the time the
previous poll took — and nothing else, because no timer on either side holds the
interrupt back. Batching is *self-clocked*: at a per-queue arrival rate λ and a
turnaround t, a poll sees on the order of λ·t packets, and polls, re-arms,
interrupts and kicks all scale as 1/(λ·t). Halve λ by spreading a fixed stream
over twice the queues and the per-packet overhead doubles. **The arithmetic in
this paragraph is inference from the code above; the code itself is quoted.**

### 4.6 The software knob that exists for exactly this problem

```c
/* net/core/dev.c:6848-6858, napi_complete_done() */
	if (work_done) {
		if (n->gro.bitmask)
			timeout = napi_get_gro_flush_timeout(n);
		n->defer_hard_irqs_count = napi_get_defer_hard_irqs(n);
	}
	if (n->defer_hard_irqs_count > 0) {
		n->defer_hard_irqs_count--;
		timeout = napi_get_gro_flush_timeout(n);
		if (timeout)
			ret = false;
	}
```

```c
/* net/core/dev.c:6896-6899 */
	if (timeout)
		hrtimer_start(&n->timer, ns_to_ktime(timeout),
			      HRTIMER_MODE_REL_PINNED);
	return ret;
```

When `ret` is false the driver does not re-enable the device interrupt
(`virtqueue_napi_complete` takes its `else` branch, `virtqueue_disable_cb`),
and the hrtimer's handler `napi_watchdog` (`dev.c:7191-7207`) reschedules the
poll `gro_flush_timeout` nanoseconds later. That is interrupt moderation done by
the guest kernel, available to a device that has none of its own. The kernel
documentation, verbatim (`Documentation/networking/napi.rst:217-238`, master;
the first three paragraphs are the same at v6.12 `:181-193`):

> Software IRQ coalescing
> -----------------------
>
> NAPI does not perform any explicit event coalescing by default.
> In most scenarios batching happens due to IRQ coalescing which is done
> by the device. There are cases where software coalescing is helpful.
>
> NAPI can be configured to arm a repoll timer instead of unmasking
> the hardware interrupts as soon as all packets are processed.
> The ``gro_flush_timeout`` sysfs configuration of the netdevice
> is reused to control the delay of the timer, while
> ``napi_defer_hard_irqs`` controls the number of consecutive empty polls
> before NAPI gives up and goes back to using hardware IRQs.
>
> The above parameters can also be set on a per-NAPI basis using netlink via
> netdev-genl. When used with netlink and configured on a per-NAPI basis, the
> parameters mentioned above use hyphens instead of underscores:
> ``gro-flush-timeout`` and ``napi-defer-hard-irqs``.

and the trade-off it states (`napi.rst:343-350`):

> It is important to note that choosing a large value for ``gro_flush_timeout``
> will defer IRQs to allow for better batch processing, but will induce latency
> when the system is not fully loaded. Choosing a small value for
> ``gro_flush_timeout`` can cause interference of the user application which is
> attempting to busy poll by device IRQs and softirq processing. This value
> should be chosen carefully with these tradeoffs in mind.

`napi.rst` gives no suggested numbers. The only values in the tree are the ones
the core installs for drivers that opt in:

```c
/* net/core/dev.c:12070-12079 */
void netdev_sw_irq_coalesce_default_on(struct net_device *dev)
{
	WARN_ON(dev->reg_state == NETREG_REGISTERED);

	if (!IS_ENABLED(CONFIG_PREEMPT_RT)) {
		netdev_set_gro_flush_timeout(dev, 20000);
		netdev_set_defer_hard_irqs(dev, 1);
	}
}
```

i.e. 20 µs and one deferral. virtio-net does not call it in either tree, so both
values are 0 on our guest. The sysfs files are
`/sys/class/net/<dev>/gro_flush_timeout` and `napi_defer_hard_irqs`
(`net/core/net-sysfs.c:522-558`, `:791-792`); per-NAPI values via netlink exist
on master (`net/core/netdev-genl.c:327-359`) and not at v6.12 (§9).

**For our instance (inference):** this knob attacks exactly the quantity §4.5
identified, on the queue-count-neutral side — it lengthens `t` instead of
raising `λ`. It is the one setting in this note that could make a 2:1 or 16:8
mapping cost what it costs on a moderated NIC, and it was zero in every case the
harness has measured. It trades latency for it, as the doc says; at ~200k req/s
of 64-byte round trips the trade may or may not be worth it, and that is a
measurement.

### 4.7 Contrast: a physical NIC batches by time, and adapts

The DIM library that every "adaptive-rx" driver uses:

```c
/* lib/dim/net_dim.c:15-21 */
#define NET_DIM_RX_EQE_PROFILES { \
	{.usec = 1,   .pkts = NET_DIM_DEFAULT_RX_CQ_PKTS_FROM_EQE,}, \
	{.usec = 8,   .pkts = NET_DIM_DEFAULT_RX_CQ_PKTS_FROM_EQE,}, \
	{.usec = 64,  .pkts = NET_DIM_DEFAULT_RX_CQ_PKTS_FROM_EQE,}, \
	{.usec = 128, .pkts = NET_DIM_DEFAULT_RX_CQ_PKTS_FROM_EQE,}, \
	{.usec = 256, .pkts = NET_DIM_DEFAULT_RX_CQ_PKTS_FROM_EQE,}  \
}
```

with `NET_DIM_DEFAULT_RX_CQ_PKTS_FROM_EQE` = 256 and a default profile index of
1 (`include/linux/dim.h:16-20`, `net_dim.c:68-76`): the device interrupts after
8 µs or 256 packets, whichever first, and the algorithm walks the table up or
down by observed rate. mlx5 turns it on whenever the firmware supports it:

```c
/* drivers/net/ethernet/mellanox/mlx5/core/en_main.c:5403-5405 */
	/* CQ moderation params */
	params->rx_dim_enabled = MLX5_CAP_GEN(mdev, cq_moderation) &&
				 MLX5_CAP_GEN(mdev, cq_period_mode_modify);
```

and its static fallback is 16 µs / 32 packets
(`en.h:141-143`, `en_main.c:4294-4303`). ixgbe:

```c
/* drivers/net/ethernet/intel/ixgbe/ixgbe_main.c:7049-7051 */
	/* enable itr by default in dynamic mode */
	adapter->rx_itr_setting = 1;
	adapter->tx_itr_setting = 1;
```

with `ixgbe_update_itr` / `ixgbe_set_itr` (`:2727`, `:2940`) moving between
`IXGBE_100K_ITR`, `IXGBE_20K_ITR` and `IXGBE_12K_ITR` (`ixgbe.h:553-555`) —
caps of 100k, 20k and 12k interrupts per second per vector.

The difference for the experiment we ran: on such a NIC each queue's interrupt
rate is bounded by a timer the operator or DIM sets, so packets per interrupt
is at least λ_q × T with T in the tens of microseconds, and when λ_q halves DIM
moves T *up*. On our device T is the poll turnaround, on the order of a few
microseconds, fixed by software latency, and it cannot adapt. *(Measured on the
third rental: ~140 µs at 49k packets/s per queue, so "a few microseconds" was
wrong by an order of magnitude — the interrupt's delivery into the guest
dominates the turnaround, not the poll. The contrast stands: that latency does
not adapt to the rate either.)* The same 2:1
mapping would therefore cost far less on a moderated NIC — the interrupt count
is bounded by queues × (1/T), not by packets — and its locality benefit, which
on an RSS device is real (§6), would have had a chance to show. **Inference,
labelled**: the numbers T are not measured; the mechanism is quoted.

### 4.8 A note on what the softirq counter counts

`/proc/softirqs` `NET_RX` increments once per handler entry
(`kernel/softirq.c:642`, `kstat_incr_softirqs_this_cpu(vec_nr)` in
`handle_softirqs`), and one entry can poll several NAPI instances and repoll a
full-weight one. The 837k-vs-2.53M figures are therefore counts of softirq
entries — wake-ups — not of polls or packets. They move in the same direction
as interrupts, which is what §4.5 predicts, but the 3x is not a 2x, and this
note does not claim to account for the remainder. *(The third rental counted
interrupts and packets as well as entries, and does account for it — see
"The mechanism, in packets per interrupt" at the end.)*

---

## 5. Kicks and exits

Every refill and every transmit submission notifies the device:

```c
/* drivers/net/virtio_net.c:2781-2787, try_fill_recv() */
	if (virtqueue_kick_prepare(rq->vq) && virtqueue_notify(rq->vq)) {
		unsigned long flags;

		flags = u64_stats_update_begin_irqsave(&rq->stats.syncp);
		u64_stats_inc(&rq->stats.kicks);
		u64_stats_update_end_irqrestore(&rq->stats.syncp, flags);
	}
```

(`start_xmit` does the same for the send queue, `virtio_net.c:3384-3390`.)
`virtqueue_notify` (`virtio_ring.c:3071-3084`) calls the transport's notify,
which for PCI is a register write:

```c
/* drivers/virtio/virtio_pci_common.c:50-57 */
/* the notify function used when creating a virt queue */
bool vp_notify(struct virtqueue *vq)
{
	/* we write the queue's selector into the notification register to
	 * signal the other end */
	iowrite16(vq->index, (void __iomem *)vq->priv);
	return true;
}
```

(`vp_notify_with_data` when `VIRTIO_F_NOTIFICATION_DATA` is negotiated,
`virtio_pci_modern.c:701-704`.) That write leaves the guest. KVM's ioeventfd
lets the host handle it without returning to the VMM process — "A guest write
in the registered address will signal the provided event instead of triggering
an exit" (`Documentation/virt/kvm/api.rst:2111-2113`, where "an exit" is the
exit to userspace: the trap into KVM is how the write is observed at all; this
reading is mine). The kick is suppressed when the device is already awake:

```c
/* drivers/virtio/virtio_ring.c:860-862, virtqueue_kick_prepare_split() */
	if (vq->event) {
		needs_kick = vring_need_event(vring_read_split_avail_event(vq),
					      new, old);
```

so a queue whose host worker is still draining it does not get kicked; a queue
whose worker went idle does. Fewer, fuller polls mean fewer idle gaps on the
host side and fewer kicks; the direction is the same as §4.5. (`rq->stats.kicks`
and `sq->stats.kicks` are in `ethtool -S`, which is how the third rental can
count them.)

---

## 6. RSS when present, and why "locality for free" is specific to transmit-mirroring

### 6.1 What an RSS device does

OASIS *Virtual I/O Device (VIRTIO) Version 1.3*, CSD01, §5.1.6.5.7.3 "Device
Requirements: RSS processing", verbatim:

> The device MUST determine the destination queue for a network packet as
> follows:
> - Calculate the hash of the packet as defined in 5.1.6.4.3.
> - If the device did not calculate the hash for the specific packet, the
>   device directs the packet to the receiveq specified by unclassified_queue of
>   virtio_net_rss_config structure.
> - Apply indirection_table_mask to the calculated hash and use the result as
>   the index in the indirection table to get the destination receive virtqueue
>   id.
> - If the destination receive queue is being reset (See 2.6.1), the device MUST
>   drop the packet.

The Linux driver fills that table with the ethtool default spread and a random
key (`virtnet_init_default_rss`, `virtio_net.c:4235-4248`;
`virtnet_rss_update_by_qpairs`, `:3713-3722`:
`indir_val = ethtool_rxfh_indir_default(i, queue_pairs)`). The receive queue is
a function of the packet's headers and nothing else. A physical NIC is the same
(`scaling.rst:38-44`: "The receive queue for a packet is determined by indexing
the indirection table with the low order bits of the computed hash for the
packet (usually a Toeplitz hash)").

So on an RSS device a flow interrupts whichever core the hash chose, whatever
core the application thread sits on, and lining the two up is work the operator
or the application does: aRFS (§1, unavailable here), ntuple filters
(`scaling.rst:74-76`), `SO_INCOMING_CPU` — the kernel records the CPU a
socket's packets arrive on (`include/net/sock.h:1196-1202`
`sk_incoming_cpu_update`, called from `tcp_v4_rcv`, `tcp_ipv4.c:2242`; readable
via `getsockopt`, `net/core/sock.c:2087`; settable as a `SO_REUSEPORT` hint,
`sock.c:1587-1589`) so that threads can adopt the connections that land on
their core — `SO_ATTACH_REUSEPORT_CBPF` (`sock.c:1490-1497`;
`net/core/sock_reuseport.c:568-606`, `reuseport_select_sock` runs the program
before the hash fallback) so that a listener group hands each connection to the
socket owned by the receiving core, or `xps_rxqs` (`scaling.rst:493-509`) so
that the *transmit* side follows the receive queue. Every one of these is a
tool for the RSS world, where the interrupt comes first and the application
follows it.

### 6.2 What automatic receive steering does instead

virtio 1.3 §5.1.6.5.6, verbatim:

> When multiqueue is enabled by VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET
> command, the device MUST use automatic receive steering based on packet flow.
> Programming of the receive steering classificator is implicit. After the driver
> transmitted a packet of a flow on transmitqX, the device SHOULD cause incoming
> packets for that flow to be steered to receiveqX. For uni-directional protocols, or
> where no packets have been transmitted yet, the device MAY steer a packet to a
> random queue out of the specified receiveq1…receiveqn.

The Linux `tun` implementation of that clause, on master (the existing note
quotes v6.12; the code is unchanged and the lines have moved):

```c
/* drivers/net/tun.c:464-481 (master @ 08dbfad3; v6.12: 525-542) */
static u16 tun_automq_select_queue(struct tun_struct *tun, struct sk_buff *skb)
{
	struct tun_flow_entry *e;
	u32 txq, numqueues;

	numqueues = READ_ONCE(tun->numqueues);

	txq = __skb_get_hash_symmetric(skb);
	e = tun_flow_find(&tun->flows[tun_hashfn(txq)], txq);
	if (e) {
		tun_flow_save_rps_rxhash(e, txq);
		txq = e->queue_index;
	} else {
		txq = reciprocal_scale(txq, numqueues);
	}

	return txq;
}
```

The table is written from the guest's transmit direction in `tun_get_user`
(`tun.c:1984` `rxhash = __skb_get_hash_symmetric(skb)`, `:2056`
`tun_flow_update(tun, rxhash, tfile)`; v6.12 `:1946`, `:2018`);
`tun_flow_update` (`tun.c:414-446`; v6.12 `:475-507`) stores
`tfile->queue_index` and refreshes `e->updated`; `TUN_FLOW_EXPIRE` is still
`3 * HZ` and `MAX_TAP_FLOWS` still 4096 (`tun.c:118`, `:116`). `tun` selects
this through `.ndo_select_queue = tun_select_queue` (`tun.c:1274`, `:1361`;
`tun_select_queue` at `:500`), unless a steering eBPF program was attached with
`TUNSETSTEERINGEBPF` (`:3447`).

Here the *application* comes first: the core a worker sends from picks the
transmit queue (XPS: `__get_xps_queue_idx`, `dev.c:4657-4658`, `if (map->len == 1)
queue_index = map->queues[0]`; `netdev_core_pick_tx` stamps `sender_cpu` at
`dev.c:4780`), the transmit queue *is* the receive queue for that flow, and the
driver's IRQ hint puts that receive queue's interrupt on the same core (§7). Once
a worker on cpu `N` has sent one packet of a flow, that flow's receive
interrupts land on cpu `N` — with no flow table in the guest, no IPI, no hash,
and no configuration. This is the alignment the textbook makes you build by
hand, and it is why `stock` already had it.

### 6.3 The two consequences that are easy to miss

- The mirror is only as good as the transmit-queue choice. With XPS cleared
  (`baseline`), `netdev_pick_tx` falls through to `skb_tx_hash`
  (`dev.c:4744-4767`, `:3556`), which hashes the socket's random `sk_txhash`
  (existing note §5.2), the transmit queue no longer follows the core, and the
  mirror faithfully delivers each flow's receive interrupt to a random core.
  That is the state whose 48.2% on-worker-core receive softirq the README
  records.
- With two queues per core (`affinity`), `map->len == 2` and
  `__get_xps_queue_idx` picks between them by `skb_get_hash` (`dev.c:4659-4661`)
  — for a locally generated TCP segment that is again `sk_txhash`. Each core's
  flows split over two transmit queues, receive mirrors both, and each receive
  queue runs at half the rate: §4.5.

---

## 7. XPS and IRQ affinity at boot, on master

### 7.1 The driver's map

```c
/* drivers/net/virtio_net.c:3989-4008, virtnet_set_affinity() */
	num_cpu = num_online_cpus();
	stride = max_t(int, num_cpu / vi->curr_queue_pairs, 1);
	stragglers = num_cpu >= vi->curr_queue_pairs ?
			num_cpu % vi->curr_queue_pairs :
			0;

	for (i = 0; i < vi->curr_queue_pairs; i++) {
		group_size = stride + (i < stragglers ? 1 : 0);

		for_each_online_cpu_wrap(cpu, start) {
			if (!group_size--) {
				start = cpu;
				break;
			}
			cpumask_set_cpu(cpu, mask);
		}

		virtqueue_set_affinity(vi->rq[i].vq, mask);
		virtqueue_set_affinity(vi->sq[i].vq, mask);
		__netif_set_xps_queue(vi->dev, cpumask_bits(mask), i, XPS_CPUS);
```

(v6.12 `:3651-3688` walks the CPUs with `cpumask_next_wrap`; the mapping is the
same.) `virtqueue_set_affinity` reaches `vp_set_vq_affinity`
(`drivers/virtio/virtio_pci_common.c:559-581`), which sets the MSI-X vector's
affinity and hint with `irq_set_affinity_and_hint` (`:577`). With 16 online
CPUs and 16 queue pairs, `stride == 1`: queue `i` ↔ cpu `i`, in both the XPS
map and the interrupt.

**The stride trap.** With 16 CPUs and `ethtool -L combined 8`, `stride == 2`
and `stragglers == 0`: queue 0 ← cpus {0, 1}, queue 1 ← {2, 3}, …, queue 7 ←
{14, 15}. That is what `xps-bounce.log` recorded (`tx-0 xps_cpus=0003`). The
driver's own idea of "8 queues on 16 CPUs" is two CPUs per queue, in the
opposite direction from the textbook's one queue per servicing core. For a
proxy pinned to cpus 0–7 it means: eight workers transmit on queues 0–3 only,
two per queue; receive mirrors onto those four queues; each queue's interrupt
is hinted to a two-CPU mask, from which the irq core picks an effective CPU
(which one is not determined by this code — inference). Anyone who runs
`ethtool -L combined 8` and expects a 1:1 layout has to rewrite every
`xps_cpus` and every `smp_affinity` afterwards, and should verify both before
reading a number.

### 7.2 When it runs, and why an unchanged `ethtool -L` reinstalls nothing

`virtnet_set_affinity` is called from `init_vqs` at probe
(`virtio_net.c:6560-6580`, at `:6574`), from the CPU hotplug callbacks
(`:4016-4030`), and — unconditionally — from `virtnet_set_channels` after the
new count has been sent to the device:

```c
/* drivers/net/virtio_net.c:4411-4421, virtnet_set_channels() */
	cpus_read_lock();
	err = virtnet_set_queues(vi, queue_pairs);
	if (err) {
		cpus_read_unlock();
		goto err;
	}
	virtnet_set_affinity(vi);
	cpus_read_unlock();

	netif_set_real_num_tx_queues(dev, queue_pairs);
	netif_set_real_num_rx_queues(dev, queue_pairs);
```

(v6.12 `:4069-4104`, `virtnet_set_affinity(vi)` at `:4098`; identical.) The
driver does not compare the new count with the old one. The comparison — and
the early return — live in the ethtool core, on both user-space paths, so that
an unchanged count never reaches the driver at all:

```c
/* net/ethtool/channels.c:125-135, ethnl_set_channels() (netlink `ethtool -L`) */
	ethnl_update_u32(&channels.rx_count, tb[ETHTOOL_A_CHANNELS_RX_COUNT],
			 &mod);
	ethnl_update_u32(&channels.tx_count, tb[ETHTOOL_A_CHANNELS_TX_COUNT],
			 &mod);
	ethnl_update_u32(&channels.other_count,
			 tb[ETHTOOL_A_CHANNELS_OTHER_COUNT], &mod);
	ethnl_update_u32(&channels.combined_count,
			 tb[ETHTOOL_A_CHANNELS_COMBINED_COUNT], &mod_combined);
	mod |= mod_combined;
	if (!mod)
		return 0;
```

(`dev->ethtool_ops->set_channels` is not called until `:187`; v6.12
`:124-133`, `:181`.)

```c
/* net/ethtool/ioctl.c:2277-2283, ethtool_set_channels() (legacy ioctl) */
	dev->ethtool_ops->get_channels(dev, &curr);

	if (channels.rx_count == curr.rx_count &&
	    channels.tx_count == curr.tx_count &&
	    channels.combined_count == curr.combined_count &&
	    channels.other_count == curr.other_count)
		return 0;
```

(v6.12 `:2105-2109`.) So `ethtool -L eth0 combined 16` on an interface already
at 16 is answered by the ethtool core with success and nothing else: no
`VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET`, no `virtnet_set_affinity`, no XPS map, no IRQ
hint. The existing note's "`virtnet_set_affinity` runs when the channel count
*changes*" is correct in effect; this is the mechanism, and it is not the
driver's.

### 7.3 The boot queue count

```c
/* drivers/net/virtio_net.c:6965-6970, virtnet_probe() (v6.12: 6550-6554, identical) */
	/* Enable multiqueue by default */
	if (num_online_cpus() >= max_queue_pairs)
		vi->curr_queue_pairs = max_queue_pairs;
	else
		vi->curr_queue_pairs = num_online_cpus();
```

i.e. `min(num_online_cpus(), max_virtqueue_pairs)`, where `max_queue_pairs`
was read from the device's `max_virtqueue_pairs` when `VIRTIO_NET_F_MQ` or
`VIRTIO_NET_F_RSS` is offered (`:6765-6768`). Sixteen vCPUs and a device
offering sixteen pairs boot with sixteen, and the 1:1 map of §7.1 follows.

---

## 8. The textbook itself, dated

Red Hat, *Performance Tuning Guide — Optimizing subsystem throughput in Red Hat
Enterprise Linux 6* (edited by Marek Suchánek), chapter 8 "Networking". Its
revision history runs from "Revision 1.0-0, Friday December 02 2011 — Release
for GA of Red Hat Enterprise Linux 6.2" to "Revision 4.6-1, Tue Jul 17 2018 —
Asynchronous update". The live pages on `docs.redhat.com` return HTTP 403 to
non-browser clients; the text below is from the Internet Archive's copies of
Red Hat's own pages (snapshot timestamps in Sources). The guide does not name a
kernel version; RHEL 6's 2.6.32 base is common knowledge but was not verified
from a primary source for this note, and the kernel's own history places RPS,
RFS and aRFS in 2.6.35 and XPS in 2.6.38 (`scaling.rst:588-593`), which is
after that base.

**§8.6 Receive-Side Scaling (RSS)** — on when, and how many queues:

> RSS is enabled by default. The number of queues (or the CPUs that should
> process network activity) for RSS are configured in the appropriate network
> device driver. […]
>
> When configuring RSS, Red Hat recommends limiting the number of queues to one
> per physical CPU core. Hyper-threads are often represented as separate cores
> in analysis tools, but configuring queues for all cores including logical
> cores such as hyper-threads has not proven beneficial to network performance.

and, describing its `/proc/interrupts` example: "by default, this particular
NIC driver creates one queue per CPU, and this system has 6 CPUs. This is a
fairly common pattern amongst NIC drivers."

**§8.7 Receive Packet Steering (RPS)** — on when:

> RPS does not increase the hardware interrupt rate of the network device.
> However, it does introduce inter-processor interrupts.
>
> […] The default value of the rps_cpus file is zero. This disables RPS, so the
> CPU that handles the network interrupt also processes the packet.
>
> […] For network devices with single transmit queues, best performance can be
> achieved by configuring RPS to use CPUs in the same memory domain. […]
>
> For network devices with multiple queues, there is typically no benefit to
> configuring both RPS and RSS, as RSS is configured to map a CPU to each
> receive queue by default. However, RPS may still be beneficial if there are
> fewer hardware queues than CPUs, and RPS is configured to use CPUs in the same
> memory domain.

**§8.8 Receive Flow Steering (RFS)** — the goal, and the configuration:

> Receive Flow Steering (RFS) extends RPS behavior to increase the CPU cache hit
> rate and thereby reduce network latency. Where RPS forwards packets based
> solely on queue length, RFS uses the RPS backend to calculate the most
> appropriate CPU, then forwards packets based on the location of the
> application consuming the packet. This increases CPU cache efficiency.
>
> RFS is disabled by default. To enable RFS, you must edit two files:
> /proc/sys/net/core/rps_sock_flow_entries — Set the value of this file to the
> maximum expected number of concurrently active connections. We recommend a
> value of 32768 for moderate server loads. […]
> /sys/class/net/device/queues/rx-queue/rps_flow_cnt — […] Set the value of
> this file to the value of rps_sock_flow_entries divided by N, where N is the
> number of receive queues on a device.

("based solely on queue length" is the guide's wording; the kernel steers RPS
"solely based on hash", `scaling.rst:318`.)

**§8.9 Accelerated RFS** — the driver requirement:

> Accelerated RFS is only available if the following conditions are met:
> - Accelerated RFS must be supported by the network interface card. Accelerated
>   RFS is supported by cards that export the ndo_rx_flow_steer() netdevice
>   function.
> - ntuple filtering must be enabled.
>
> […] Red Hat recommends using accelerated RFS wherever using RFS is appropriate
> and the network interface card supports hardware acceleration.

**§8.10 NIC Offloads** is about TSO/UFO/GSO/LRO/GRO, not steering; its one
sentence of advice — "Offloads should be used on high speed systems that
transmit or receive large amounts of data and favor throughput over latency" —
does not bear on this question and is recorded only for completeness.

Read against the current tree, the guide's conditions are the kernel's
conditions: RSS one queue per core (`scaling.rst:83-88`, `118-121`); RPS for
single-queue devices or fewer queues than CPUs, otherwise redundant
(`scaling.rst:238-249`); RFS off by default, two files to enable
(`scaling.rst:388-396`); aRFS only with `ndo_rx_flow_steer` and ntuple
(`scaling.rst:455-460`). None of it has changed in substance since 2011. What
the guide does not contemplate is a device that has no RSS, no moderation and
no aRFS, and that ties the receive queue to the transmit queue — which is the
device we have.

---

## 9. v6.12 vs master, for the paths above

| Path | v6.12 | master @ 08dbfad3 | Material? |
|---|---|---|---|
| RFS record helpers | `include/net/rps.h:101-121` | `rps.h:88-106`, `149-157` (`rfs_is_needed()` wrapper added) | No |
| `get_rps_cpu` | `dev.c:4604` (hash at `:4636`) | `dev.c:5163` (hash at `:5194`); flow tables addressed through tagged pointers (`rps_tag_ptr`) | No — same control flow |
| RPS backlog / IPI | `napi_schedule_rps :4771`, `enqueue_to_backlog :4857`, `net_rps_send_ipi :6050` | `:5340`, `:5429`, `:6663` | No |
| `rps_default_mask` | `net-sysfs.c:1089-1092` | `:1190-1206` (under a mutex) | No |
| `napi_complete_done` deferral | reads `n->dev->gro_flush_timeout` / `n->dev->napi_defer_hard_irqs` (`dev.c:6236-6243`): per-device only | reads per-NAPI values (`dev.c:6848-6858`, `net/core/dev.h:250-326`), stored in `napi_config` (`dev.c:7534-7563`); settable per NAPI over netlink (`netdev-genl.c:327-359`) plus `irq_suspend_timeout`; v6.12 `netdev-genl.c` has none of these attributes | Yes, for how the knob of §4.6 is applied; the sysfs device-wide files exist in both |
| `napi.rst` | 254 lines; "Software IRQ coalescing" `:181-193` | 510 lines; same paragraphs `:217-229` plus per-NAPI netlink and IRQ suspension | Doc only |
| virtio-net NAPI / coalescing | `virtqueue_napi_complete :711`, `virtnet_poll :2831`, `virtnet_set_coalesce :5069`, `virtnet_coal_params_supported :5042`, netdim `:5011` (VQ_NOTF_COAL-gated `:4874`) | `:734`, `:3004`, `:5388`, `:5361`, `:5330` (`:5201-5202`) | No — v6.12 already has netdim and the same gates |
| virtio-net hash report condition | `:2363` | `:2507` | No |
| `virtnet_set_affinity` | `:3651-3688` (`cpumask_next_wrap` loop) | `:3975-4014` (`for_each_online_cpu_wrap`) | No — same map |
| `virtnet_set_channels` / boot count | `:4069-4104`, `:6550-6554` | `:4388-4424`, `:6965-6970` | No |
| `virtnet_set_queues` | plain `VQ_PAIRS_SET` | RSS-aware path when `has_rss` (`:3743-3766`) | Not without RSS |
| ethtool unchanged-count skip | `channels.c:133`, `ioctl.c:2105-2109` | `channels.c:134`, `ioctl.c:2279-2283` | No |
| `virtio_ring.c` re-arm / kick | `:905`, `:734`, `:2483`, `:2570` | `:1109`, `:843`, `:3187`, `:3280` (ops-table dispatch, in-order support added) | No |
| `tun.c` steering | `:525`, `:475`, `:1946`/`:2018` | `:464`, `:414`, `:1984`/`:2056` | No |
| `scaling.rst` | — | RSS indirection-table wording, symmetric-OR-XOR, RFS suggested sizes 32768→65536, `netif_enable_cpu_rmap()`; the RPS "redundant" paragraph is identical | No |

Nothing between 6.12 and master changes the answer; the guest's kernel line
would give the same result as the tree this note cites.

---

## What this implies for our instance

Everything in this section is inference from the sources above applied to the
measured state of the second rental; none of it is itself measured unless it
says so.

- **`stock`.** `rps_needed` off, so packets go straight from GRO to
  `__netif_receive_skb_list` on the interrupting core. The interrupting core is
  the sending worker's core, by transmit-mirroring through the driver's 1:1 XPS
  map and IRQ hint. Eight queue pairs carry traffic because eight cores send.
  Per-queue arrival rate is one eighth of the stream; packets per poll follow
  it.
- **`affinity`.** Same locality — every receive interrupt still lands on a
  worker core (measured: 100% of receive softirq on cores 0–7) — but each core's
  XPS entry names two queues, so its flows split over two queue pairs and each
  runs at one sixteenth of the stream. Twice the polls, re-arms, interrupts and
  kicks per packet by §4.5, with no time-based moderation to absorb it (§4.4).
  Measured: 3x the `NET_RX` softirq entries; the excess over 2x is not accounted
  for here.
- **The third rental's textbook case** (`ethtool -L combined 8`, 1:1). The
  driver's own map after `-L 8` is *two CPUs per queue* (§7.1), so a 1:1 layout
  exists only if the harness overwrites all eight `xps_cpus` and all eight
  `smp_affinity` values after the channel change and verifies both. Done
  correctly, it should reproduce `stock`'s per-queue rate on eight queues and
  therefore its batching; the remaining difference from `stock` is whether the
  eight *unused* queue pairs of `stock` cost anything (their interrupts were
  77–124 against ~55,000 — measured — so the prediction is "no measurable
  difference"). Done as the driver leaves it, it is a four-queue configuration
  with cross-core delivery for half the workers, and its number means something
  else.
- **RPS on.** Adds the software hash, the backlog lock and a second NAPI pass
  per packet, and — unless each queue's `rps_cpus` names exactly its own core —
  destroys the locality and pays a hypercall per remote wake-up. Prediction:
  below `stock` in every configuration.
- **RFS on.** Records the core that is already interrupting; every packet takes
  the local backlog detour (§3.3) plus the hash. Prediction: below `stock`, with
  no IPIs.
- **Saturation.** As the offered load rises, λ per queue rises and packets per
  poll rise with it at any queue count; the batching penalty of a 2:1 split
  should *shrink* in relative terms toward saturation. Direction only.
  *(Refuted by the third rental, 2026-08-30: packets per poll did rise at both
  queue counts, but the penalty grew — 1.5x at 384 connections, 1.9x at 1,536
  — because the eight-queue configurations rose into the device's own delivery
  batching (34–38 packets per interrupt) while the sixteen-queue one stayed
  self-clocked at 4.6. The direction was wrong; see "Under load".)*
- **`gro_flush_timeout` / `napi_defer_hard_irqs`** (§4.6) are the one untested
  lever that changes `t` rather than `λ`. They were 0 in every case measured so
  far.
- **What remains unknowable from the guest**: whether the host is
  `tun`/`tap` + `vhost-net`, whether its CPUs have IPI virtualisation, and what
  the interrupt delivery latency into this guest is. §4.5's `t` is that latency
  plus poll time and it has not been measured; only its consequences have.

---

## What the third rental measured (2026-08-30)

Two Linode instances again — `g6-dedicated-16` proxy, `g6-dedicated-32` load
host, `sg-sin-2`, Debian 13 / 6.12.88, virtio-net at sixteen queue pairs, host
CPU reported as AMD EPYC 7713 under KVM. Raw logs and the full tables:
`docs/research/data/2026-08-30-textbook/`. Same load point as the second
rental — 8 generators x 48 connections x 64-byte round trips, 15 s per repeat
— six fresh invocations per case, order rotated, two repeats each. Everything
in this section is measured on our instance; nothing is sourced from upstream.

### The textbook configuration measures the same as leaving the NIC alone

`q8` is §8's prescription done as written: `ethtool -L combined 8`, then queue
*k*'s interrupt pair to cpu *k* and `xps_cpus` tx-*k* → cpu *k* — the 1:1
layout the driver's own post-`-L 8` map does *not* give (§7.1's stride trap),
verified in `q8-restore.log` before the run. Requests per core-second of proxy
CPU:

| case | median | min–max | spread | vs `stock` |
|---|---|---|---|---|
| `q8` — the textbook | 44,847 | 44,211–46,550 | 5.0% | +3.7% |
| `stock` | 43,254 | 42,609–46,855 | 9.1% | — |
| `affinity` — sixteen queues, two per core | 30,801 | 29,808–31,410 | 5.1% | −28.8% |

`stock → q8` is inside `stock`'s own spread. `stock → affinity` reproduces the
second rental's −28.9% to a tenth of a point, on a different host. And
`q8 → affinity` — the same locality, one queue per core against two — is
**−31.3%**, which is the whole gap. The second rental did not measure tuning
against no tuning; it measured two queues per core against one. On this
device, doing nothing *is* the textbook configuration, reached by the driver's
defaults and the proxy's core mask, and the textbook done by hand lands in the
same place.

### The mechanism, in packets per interrupt

This run counted receive packets, receive interrupts and `NET_RX` entries over
every window (the `packets` line in `main-full.log`). Medians over twelve
repeats per case:

| case | rx packets/s | active queues | packets per rx interrupt | rx interrupts per 1000 packets | `NET_RX` entries per 1000 packets |
|---|---|---|---|---|---|
| `stock` | 391k | 8 | 6.8 | 148 | 172 |
| `q8` | 398k | 8 | 6.4 | 147 | 175 |
| `affinity` | 392k | 16 | 2.4 | 411 | 458 |

Receive packets per request: **1.97 in every repeat of every case.** No
configuration changed what crossed the wire — no ACK coalescing effect, no
GRO effect — only how many polls it took. That is the fact §4.8 was missing,
and it also closes §4.8's question: the second rental's "3x softirq entries"
is 2.7x here in entries and 2.8x in interrupts, for a 2x split.

Why more than 2x — §4.5's arithmetic, now with numbers (inference from the
counts, labelled): at `stock`'s ~49k packets/s per queue the interrupt-driven
turnaround is 6.8 ÷ 49k ≈ 140 µs; at `affinity`'s ~24.5k per queue it is
2.4 ÷ 24.5k ≈ 98 µs. Turnaround shrinks when polls find less, because the poll
itself is part of it: with *t = L + c·P* (delivery latency plus per-packet poll
time), the two points give *L ≈ 76 µs, c ≈ 9 µs*, and the self-clocked
*P = λL / (1 − λc)* then predicts 7.0 packets per interrupt for `q8` against
6.4 measured. Two parameters fitted to two points and checked on one more;
the mechanism is §4.2–§4.5, the fit is not a measurement.

### RPS and RFS: the first measurements this repo has

| case | req / core-second | vs `stock` | rx interrupts per 1000 pkts | `NET_RX` per 1000 pkts | throughput | worst p99 |
|---|---|---|---|---|---|---|
| `rps` — `rps_cpus=00ff` | 37,862 | −12.5% | 160 | 417 | 182k (−3.7%) | 10.2 ms |
| `rfs` — 32768 / 2048 per queue | 45,378 | +4.9% | 151 | 170 | 190k | 9.8 ms |
| `stock` | 43,254 | — | 148 | 172 | 189k | 10.1 ms |

RPS as §2 predicted: the device's interrupt rate is untouched (§2.5, "it does
not increase hardware device interrupt rate"), `NET_RX` entries go 2.4x — one
per IPI'd backlog run on the hashed core — and it costs an eighth of the
per-core efficiency, for a spread of softirq work that was already even
(`rx_cpu` 1.18x max/min against `stock`'s 1.5x, and `stock`'s worker spread
was 4.9%). RFS as §3.4 predicted, in the "no gain" sense: indistinguishable
from `stock` on every column. §3.4's mechanism — it records the core that is
already interrupting, and the local backlog detour of §3.3 costs less than
this harness resolves — is consistent with that and not verified by it: a
same-CPU backlog run inside one `net_rx_action` adds no `NET_RX` entry, so the
entry counts cannot separate "engaged and cheap" from "never engaged", and the
`/proc/net/softnet_stat` check §3.4 named was not read. *(Settled 2026-08-31,
fourth rental: engaged — with `rps_cpus` beside the flow tables the socket
table overrides the map, `rps -> rpsrfs` +33.7% per core with NET_RX at
`stock`'s count; see `2026-08-31-software-knobs-on-virtio-net.md`.)* The mask for `rps` was the eight worker cores, not all
sixteen, so the CPU budget stayed equal to `stock`'s; a mask over every CPU
would have added the budget confound `baseline` suffers from on top.

### Software interrupt coalescing loses here, and the reason is the number above

`defer` — `napi_defer_hard_irqs=2`, `gro_flush_timeout=50000` — measured
38,018 req/core-second, −12.1%, with the tightest spread of the run (2.9%).
Hardware interrupts fell 2.6x, to 58 per 1000 packets; `NET_RX` entries
*rose* to 248 per 1000, above `stock`'s 172. Its entries exceeded its
interrupts by 1.12M against ~140k at `stock` — entries are not polls (§4.8),
but nothing except the timer adds a million of them — and each of those polls
found ~4 packets against the interrupt path's 6.8. A
50 µs timer re-polls sooner than the ~140 µs the interrupt path was already
taking, so §4.6's knob, at that value, polled *more* often, not less — and
each timer poll arms an hrtimer, which on a KVM guest is a trap the interrupt
path did not pay (inference, as §2.3). To batch more than `stock` the timeout
must exceed the interrupt turnaround, at that much added latency per packet;
not measured. *(Measured 2026-08-31, fourth rental: at 200 µs, +7.1% per core
with disjoint ranges, 78 packets per interrupt against stock's 7 — the sign
flips above the turnaround. See `2026-08-31-software-knobs-on-virtio-net.md`.)*

### Under load: two per-queue limits, neither in the guest

`bench/nic-load.sh` ran `stock`, `affinity`, `q8` and `rps` at sixteen
generators x {24, 96, 192} connections — 384, 1,536 and 3,072 client
connections — four fresh invocations per point, rotated, 12 s each
(`sweep.log` and the per-load logs in the data directory; the full table is in
its README). Medians:

| conns | case | req/s | per core | worst p99 | proxy cpu | pkts / rx irq |
|---|---|---|---|---|---|---|
| 384 | `stock` | 196,058 | 46,007 | 10.7 ms | 53% | 6.8 |
| 384 | `affinity` | 202,070 | 31,234 | 11.0 ms | 81% | 2.4 |
| 1,536 | `stock` | 216,260 | 72,215 | 18.8 ms | 37% | 34.0 |
| 1,536 | `q8` | 210,527 | 73,039 | 19.5 ms | 35% | 38.3 |
| 1,536 | `rps` | 213,935 | 59,114 | 18.8 ms | 47% | 24.1 |
| 1,536 | `affinity` | 261,489 | 37,951 | 18.7 ms | 83% | 4.6 |
| 3,072 | `stock` | 226,565 | 46,949 | 27.4 ms | 64% | 7.3 |
| 3,072 | `q8` | 224,426 | 50,449 | 44.4 ms | 55% | 21.1 |
| 3,072 | `affinity` | 260,635 | 36,339 | 26.9 ms | 90% | 5.2 |

**The prediction in "What this implies" was half right and half refuted.**
Packets per poll do rise with load at any queue count — `stock` from 6.8 to
34 packets per interrupt between 384 and 1,536 connections, and its per-core
efficiency from 46k to 72k with it; `affinity` from 2.4 to 4.6 and 31k to 38k
— but the penalty of the split did not shrink, it grew, from 1.5x to 1.9x,
because the two queue counts stopped batching by the same mechanism. And at
1,536 connections every eight-queue
configuration stops at 211–216k req/s with the proxy at 35–47% of its cores,
*less* busy than at 384, while the sixteen-queue `affinity` continues to 261k
at 83%. The eight-queue guest is idle, receiving each queue's ~53k packets/s
each way in batches of 34–38 at ~1.6k interrupts/s per queue: the device is
delivering at that rate and no faster, and the guest is waiting for it. The
limit is per queue and it is not in the guest.

**Inference, labelled:** the reference backend for a virtio-net device is one
`vhost` worker per queue pair (`drivers/vhost/net.c`, first note §2.2), and a
per-queue-pair service ceiling of roughly 100k packets/s in both directions
is what one such thread on a shared host would present. The guest cannot see
the host, so the mechanism is not established; the ceiling is measured. What
follows from it is the one place the textbook's "more queues" pays on this
device, and it is not the place the textbook names: **not locality, not
interrupt balance, but host-side parallelism** — and it is bought at about
twice the guest CPU per request, because the second queue per core halves the
batching (§4.5) exactly as it did at low load.

**At 3,072 connections the mirror itself degrades.** The proxy carries a
client flow and an upstream flow per connection — 6,144 through its tap —
which is past `MAX_TAP_FLOWS` = 4096 in the Linux `tun` driver (first note
§2.4, `tun.c:116` at master): flows beyond the cap are never recorded, and
`tun_automq_select_queue` falls back to `reciprocal_scale(hash, numqueues)`
over all sixteen queues for them (§6.2). The guest-side symptom is exactly
that: at `stock`, cores 8–15 — which the proxy never transmits from — take
~85k `NET_RX` entries each against ~17k on the worker cores, about one packet
per entry; `other_cores` goes from ~12 to 216–311 jiffies; batching collapses
from 34 to 7.3 packets per interrupt and per-core efficiency from 72k to 47k.
`q8` can only spill onto its own eight queues, so it keeps its efficiency
(50k) and its `other_cores` (12), and takes the worst latency of the run (p99
44 ms) because nothing relieves its eight host-side queues. `affinity` is
immune — every one of its sixteen queues already sits on a worker core — and
records its evenest worker spread. And the first rental's unexplained "knee"
— 223k req/s at 2,048 connections against 187k at 4,096
(`docs/research/data/2026-08-30-nic/`) — sits precisely where a 4,096-flow
cap on 2 x 2,048 flows puts it. This is the first host-side prediction of
these notes to meet a measurement, and it held; the host mechanism is still
inference, the symptoms are not.

**What this does to the verdict.** Per core, `stock` and `q8` lead at every
load measured — 1.5x at 384 connections, 1.9x at 1,536 — so "leave the NIC
alone" is the efficient configuration throughout. It is not the fastest one
past the queue ceiling: a proxy that needs more than ~200k req/s of this
workload on this host needs more than eight queues in play and pays for them
in batching, and a proxy holding more than ~2,000 client connections here
should expect the mirror to start missing. Throughput at a fixed concurrency
is a latency measurement, and here the latency floor is the device's
per-queue delivery rate, not anything the guest does.

### What this settles, and what it does not

- **The second rental's headline narrows to what it measured:** at equal
  locality, two queues per core costs about 30% against one. "The tuning is
  worse than doing nothing" was the wrong sentence. The right one: on this
  device, doing nothing already is the textbook configuration, and the textbook
  done by hand measures the same.
- RPS costs and RFS does nothing here — both as `scaling.rst` §2.5 predicts for
  a device that already has a receive queue per servicing core. aRFS could not
  be measured because it cannot be configured (§1).
- Latency and throughput were flat across all six cases at this load point
  (worst-p99 medians 9.8–10.3 ms, throughput 182–190k); every difference is
  CPU per request.
- Under load the queue count matters twice, for reasons the textbook does not
  name: the device serves each queue at a fixed rate (~53k packets/s each way
  here), so the queues the workers transmit on cap throughput at ~27k req/s
  per queue of this workload, and past ~4,096 flows the transmit-mirror stops
  recording and spills a third of the traffic across every queue. More queues
  buy throughput past the first limit and immunity to the second, at twice the
  guest CPU per request. Both limits are measured; the host mechanisms behind
  them are inference.
- Of the validation the session was planned around: the textbook configuration
  was run and its state verified before and during the run. The saturation
  sweep ran 1x, 4x and 8x of the second rental's connection count, not 2x, so
  the throughput crossing between `stock` and `affinity` is bracketed between
  384 and 1,536 connections rather than located; per core they never cross;
  and "once the cores are full" is unreachable for an eight-queue configuration
  on this host (64% at most, at 3,072 connections). RPS was run on `stock` and
  not on the textbook configuration, because the two are the same
  configuration in every measured column and RPS on one would measure RPS on
  the other. A physical NIC was not bought: the three device-specific
  mechanisms in "Bottom line" 3 answer the sign question as inference, and only
  a physical NIC can turn that into a measurement.
- Still one virtio-net device on one instance type in one region, with no RSS
  and no moderation. "Bottom line" 3's inference about the sign of the same
  experiment on an RSS NIC with hardware moderation remains inference.

---

## Sources

**Linux, master @ `08dbfad3f5040f5bdb6c529da20d6d4e81fefd72` (2026-08-29)** —
read from `https://raw.githubusercontent.com/torvalds/linux/08dbfad3f5040f5bdb6c529da20d6d4e81fefd72/<path>`
- `drivers/net/virtio_net.c`, `drivers/net/tun.c`, `drivers/virtio/virtio_ring.c`,
  `drivers/virtio/virtio_pci_common.c`, `drivers/virtio/virtio_pci_modern.c`,
  `drivers/vhost/vhost.c`, `drivers/vhost/net.c`
- `net/core/dev.c`, `net/core/dev.h`, `net/core/gro.c`, `net/core/hotdata.c`,
  `net/core/net-sysfs.c`, `net/core/netdev-genl.c`, `net/core/sysctl_net_core.c`,
  `net/core/flow_dissector.c`, `net/core/sock.c`, `net/core/sock_reuseport.c`,
  `net/ethtool/channels.c`, `net/ethtool/ioctl.c`, `net/ipv4/af_inet.c`,
  `net/ipv4/tcp_ipv4.c`, `net/socket.c`, `io_uring/net.c`, `kernel/softirq.c`
- `include/linux/netdevice.h`, `include/linux/skbuff.h`, `include/linux/dim.h`,
  `include/net/rps.h`, `include/net/sock.h`, `include/net/gro.h`,
  `include/uapi/linux/virtio_net.h`, `include/uapi/linux/virtio_ring.h`
- `lib/dim/net_dim.c`;
  `drivers/net/ethernet/mellanox/mlx5/core/{en_main.c,en_arfs.c,en.h}`,
  `drivers/net/ethernet/intel/ixgbe/{ixgbe_main.c,ixgbe.h}`,
  `drivers/net/ethernet/broadcom/bnxt/bnxt.c`,
  `drivers/net/ethernet/intel/ice/{ice_main.c,ice_arfs.c}`,
  `drivers/net/ethernet/sfc/{efx.c,rx_common.c}`
- `arch/x86/kernel/kvm.c`, `arch/x86/kvm/vmx/vmx.c`,
  `arch/x86/kvm/vmx/capabilities.h`, `arch/x86/include/asm/vmxfeatures.h`
- `Documentation/networking/scaling.rst`, `Documentation/networking/napi.rst`,
  `Documentation/admin-guide/sysctl/net.rst`,
  `Documentation/virt/kvm/api.rst`, `Documentation/virt/kvm/x86/hypercalls.rst`,
  `Documentation/virt/kvm/x86/cpuid.rst`

**Linux v6.12** — the same files where cited, read from
`https://raw.githubusercontent.com/torvalds/linux/v6.12/<path>`:
`drivers/net/virtio_net.c`, `drivers/net/tun.c`, `drivers/virtio/virtio_ring.c`,
`net/core/dev.c`, `net/core/net-sysfs.c`, `net/core/netdev-genl.c`,
`net/core/sysctl_net_core.c`, `net/ethtool/channels.c`, `net/ethtool/ioctl.c`,
`include/linux/netdevice.h`, `include/net/rps.h`, `include/net/sock.h`,
`Documentation/networking/scaling.rst`, `Documentation/networking/napi.rst`.

**Specification**
- OASIS, *Virtual I/O Device (VIRTIO) Version 1.3*, CSD01 — §5.1.6.5.6
  "Automatic receive steering in multiqueue mode", §5.1.6.5.7 "Receive-side
  scaling (RSS)", §5.1.6.5.7.3 "Device Requirements: RSS processing".
  <https://docs.oasis-open.org/virtio/virtio/v1.3/csd01/virtio-v1.3-csd01.html>
- `oasis-tcs/virtio-spec`, `device-types/net/description.tex` at `master`
  (working draft; cross-checked, same normative text).

**Red Hat** — *Performance Tuning Guide: Optimizing subsystem throughput in Red
Hat Enterprise Linux 6*, chapter 8, §8.6–§8.10 and Appendix A "Revision
History". The live pages
`https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/6/html/performance_tuning_guide/{network-rss,network-rps,network-rfs,network-acc-rfs,network-nic-offloads}`
returned HTTP 403 to every non-browser fetch attempted (2026-08-30); the text
quoted is from the Internet Archive's raw copies of those pages:
- single-page guide (all sections, revision history):
  <https://web.archive.org/web/20250327014327id_/https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/6/html-single/performance_tuning_guide/index>
- `network-rps`: <https://web.archive.org/web/20241210000644id_/https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/6/html/performance_tuning_guide/network-rps>
- `network-rfs`: <https://web.archive.org/web/20250114151408id_/https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/6/html/performance_tuning_guide/network-rfs>
- `network-acc-rfs`: <https://web.archive.org/web/20241214234726id_/https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/6/html/performance_tuning_guide/network-acc-rfs>
- `network-rss` (2022 copy of the earlier `access.redhat.com` URL, used to
  cross-check §8.6): <https://web.archive.org/web/20220128013827id_/https://access.redhat.com/documentation/en-us/red_hat_enterprise_linux/6/html/performance_tuning_guide/network-rss>

**Not fetched, cited by name only** — Intel SDM Vol. 3, "VMCALL — Call to VM
Monitor" (that a hypercall is a VM exit); the RHEL 6 kernel base version.
Both are marked where used.

**This repository** —
`docs/research/2026-08-30-virtio-net-receive-steering-without-rss.md`,
`docs/research/data/2026-08-30-steering/README.md` and the logs beside it, for
every measured number.

No blog posts, forum answers, or secondary summaries were used.
