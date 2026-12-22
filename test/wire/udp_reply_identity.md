# Process / Wire: whole datagrams and reply identity (#186)

The acceptance seam of #167 for UDP wire semantics. `udp_reply_identity.py`
runs the real `zl4` binary, unprivileged, in fresh anonymous network namespaces
and judges it only by what independent peers observe. The proxy's counters are
a second witness: they can make a result contradictory, never excuse a missing
datagram.

| File | What it is |
|---|---|
| `udp_reply_identity.sh ZL4 OUT.jsonl [options]` | One run: a private namespace, a watchdog, the kernel and boot checked. Exit 0 pass, 1 fail, 2 invalid. |
| `udp_reply_identity.py` | The driver. Phases `wire`, `refusal`, `pressure`. One JSON record per check. |
| `udp_reply_identity_reference.py` | A second, independent relay (Python, `IP_PKTINFO`/`IPV6_PKTINFO`) that the gate must pass. `--plant NAME` injects one defect. Not a product. |
| `udp_reply_identity_selftest.py WORKDIR` | The gate's own controls: the clean relay must pass; each of seven plants must fail for its stated reason. |
| `udp_blocked.sh ZL4 OUT.jsonl [CASE...]` | A supplement, judged on its own: replies blocked on the return path at relief, session expiry and SIGTERM, and the documented UDP cutoff at a stop (#190). `FAULT=` plants a fault that must fail. |

Lab scripts and the original counterexamples: `docs/research/data/2026-12-20-issue186-wire-gate/`.
The [integrated candidate record](../../docs/research/data/2026-12-20-issue186-wire-gate/candidate/README.md)
includes `-j1` reproduction commands for the unchanged gate plus
`udp_blocked.py` (blocked return, relief, session expiry, TERM and actual file
flags) and `udp_pktinfo_required.py` (mandatory option refusals). These
supplements do not change the original gate or count towards its 715 checks.

## What it checks

**wire** (2 workers, `buffer_size 4096`). Namespaces C (clients) — R (router) ==
H (proxy) — S (servers). H has a primary and a secondary (VIP) address on net A,
an address on net B whose return route leaves by net A, an AnyIP prefix, and
`fe80::1` on net A that R reaches with a scope.

- Listeners: wildcard `0.0.0.0`, `[::]` (dual-stack) and `[::ffff:0.0.0.0]`; bound IPv4, IPv6, IPv4-mapped and scoped link-local; a sibling bound on the primary.
- Every way of reaching each listener (primary, VIP, other interface, AnyIP, mapped, link-local), unconnected (to see a wrong source) and connected (as real clients are).
- One persistent client socket reaching every VIP at once, beside a sibling client and a sibling listener, replies answered in reverse order.
- Empty, 1, 12, limit−1 and exact-limit datagrams both ways; limit+1 and the IP maximum must arrive nowhere, and the session must work afterwards. The limits are those the proxy declares at start, bounded by the documented contract (`buffer_size − 112 ≤ request ≤ buffer_size`, reply `= buffer_size`).
- Each datagram: exact bytes and length, the socket it reached, source address, port and scope. Anything else arriving anywhere is a duplicate or a foreign frame.
- `zl4_udp_oversized` must equal the over-limit datagrams dropped on the wire; no I/O errors; a clean exit.
- Group destinations (#165) are sent last and **recorded, not judged**.

**refusal** (#150): `proxy_protocol v1|v2` on a UDP listener must exit 2 and leave its port free; a control without it must start.

**pressure**: the supported-kernel comparison of `docs/research/2026-12-19-udp-contracts.md` (c24d70a), rebuilt: `small` (6 clients × 54 × 1,200 B, `sndbuf 1`, 1 Mbit/s TBF), `vip` (one client × 6 VIPs), `bound` (a bound listener), `defaults` (128 × 60, default knobs, 10 Mbit/s). Each runs first unshaped (the no-pressure control), then shaped. A missing, altered, misdirected or duplicated reply fails **even when the counters account for it**.

**Preconditions make a run invalid (exit 2), never a pass**: binary digest, `-V` commit, kernel release and boot id; every routing path proven by plain sockets first; observers dropped nothing (`/proc/net/udp` drops); pressure engaged (`bufs_held` sampled), whole burst taken in, no qdisc loss; `sch_tbf` already loaded (the driver never loads a module unless `--allow-module-autoload`). A phase not run is named, and the status is then invalid. No check infers UDP ordering.

Root is needed only to build the namespaces; the proxy runs as `$SUDO_UID`
with no supplementary groups. Nothing outside the namespaces changes.
