# #186: production wildcard replies on the integration branch

The unmodified Process / Wire gate `f2bd5077…` is the acceptance test. The
[earlier record](../README.md) keeps the REDs and gate controls: `6b446b5`
failed 148/691 wire/refusal checks on **each** boot. Held #164 (`293dd2f`)
passed source identity but delivered only 257/324 shaped small and VIP replies
and 6,240/7,680 shaped default replies in its last floor run. Local errors
reconciled the losses but did not excuse them. The separate mode trial was a
diagnostic, not the implementation or the baseline.

## Integration and policy

`93226f7` adapts the packet-info, session key, and reply-lifetime logic from
`a71671e` on #164, without merging that PR or its unrelated TCP changes.
The two historical decisions remain distinct:
[#164 wildcard ADR-0029](https://github.com/cyljacky02/zl4/blob/293dd2f/docs/adr/0029-wildcard-udp-listener-answers-from-the-address-reached.md)
and [#162 health ADR-0029](https://github.com/cyljacky02/zl4/blob/91636a3/docs/adr/0029-udp-health-names-its-evidence.md).
Neither is superseded here. No movement policy, UDP PROXY, kernel floor,
release manifest or slot policy change.

Only wildcard UDP listener files are blocking, by role at creation on every
kernel. A nonblocking file can turn a `SENDMSG` retry in io-wq into terminal
`EAGAIN` on the floor ([kernel and pressure evidence](https://github.com/cyljacky02/zl4/blob/c24d70a/docs/research/2026-12-19-udp-contracts.md)).
No synchronous data reads/writes on this role, `MSG_DONTWAIT`, application
resubmit loop or extra packet queue. The issuer continues driving the ring.
Other listeners and upstream sockets stay nonblocking. Bound and group
replies use plain `SEND`. A named reply uses an SQ-lived header and iovec
(72 bytes per SQ entry on wildcard workers); payload and immutable source
control stay put until the target completes. Neither an empty active count
nor a cancel CQE releases a still-referenced session.

`2e16efe` exposed a budget miss in the first integration: `sampled_drops`
from #188 plus the new source exceeded #149's 144-byte session bound. The
floor test run used the earlier build's options and failed just that test.
`c06c557` stores the 16/28-byte sockaddr length in a byte. #174 still treats
`[::ffff:0.0.0.0]` as IPv4-only; its socket uses the IPv6 ancillary ABI.
See the [operator notes](../../../../../README.md#udp) for scope, groups,
routed addresses and old-egress fencing.

## Runs and receipts

Directories are keyed by compiled revision and guest. `build.log` holds the
boot, available memory, Zig version, source and executable digests. The
first row of `rows.jsonl.gz` binds the binary digest, `-V`, gate hash, kernel,
boot and UID. Kernel and boot are pinned before every stage. Both guests are
aarch64; only the proxy and ordinary tests run as the unprivileged caller.

| Revision | Change | z156-floor, Debian 6.12.115 | z149-next, Ubuntu 6.18.68 |
|---|---|---|---|
| `93226f7` | first source fix on `6b446b5` | gate 715/715, focused 15/15, blocked pilot | gate 715/715, focused 15/15 |
| `2e16efe` | compactness RED | 20/21 | not run |
| `868f9dd` | integrated #175 `c28b730`, compact fix and dispatch test | 715/715, focused 22/22 | 715/715, focused 22/22 |
| `f77cd5f` | integrated `234b38d` (#169 and #175 descriptor fix) | 715/715, focused 22/22 | 715/715, focused 22/22 |

The subsequent `ec2db20` integration merge changed only documentation and
attributes, not build inputs or gates. `868f9dd` also records both failed
option-driver starts (`options.log`: non-root cannot read `/proc/1/ns/net`)
and the corrected `options2.log` after checking isolation before privilege
drop. The pilot `blocked1.log` used the first flag decoder; the later one
identifies the mapped and native sockets separately. These are not rerun
counts for the acceptance gate.

On `f77cd5f`, each guest passed 691 wire/refusal and 24 pressure checks;
all 363 preconditions held. No invalid or omitted phase. The control port
was free after exit. Each of small, six VIPs from one client and bound had
324/324 exact replies both shaped and unshaped; default geometry 7,680/7,680
both ways. Shaped peaks sampled 321 held for each small case and 7,538
(floor) / 7,535 (next) for defaults, versus zero unshaped. No qdisc drops.
No ordering inference. Group traffic is recorded, not adjudicated.

Additional `f77cd5f` observations, both boots:

- `options.log`: all seven option denials (one IPv4 and three per IPv6
  wildcard spelling) still permit `-t` but prevent worker 0 from serving,
  exit 1, port available. Faults use child-only seccomp, not host changes.
- `blocked.log`: `/proc` socket flags match the roles, including separate
  mapped-wildcard and bound `::1` listeners on one port. At 32 kbit/s with
  `sndbuf 1`, 37/40 sends were pending. Releasing pressure gave 40/40 exact
  source, port and bytes. Expiring the session first cancelled its return
  receive with 37 sends still pending and zero active; relief again gave
  40/40. TERM **without** relief returned 0 after 228.23 / 230.55 ms, with
  three local completions, 37 terminal failures and no buffers or sends
  outstanding. Only two replies were observed by the client in the bounded
  stop window, with qdisc backlog: not a delivery guarantee or a final loss
  count. An ordinary socket could immediately bind the port.
- `unit.log`: targeted Debug tests, including a separate synthetic named-send
  cancellation schedule at Worker Dispatch (cancel completion before target),
  stale control, refused teardown/control cancels and bounded unsettled stop.
  The process experiment cancels a receive, not individual sends.

## Reproduce

From the repository root, export `git archive f77cd5f src build.zig
build.zig.zon test/wire` and `lab/candidate.sh` into a **new** private
persistent guest directory. In that directory on either pinned boot:

```bash
set -euo pipefail
for stage in build unit gate blocked options; do
  flock -x -w 1200 /tmp/zl4-167-timing.lock bash candidate.sh f77cd5f "$stage" 2>&1 | tee "$stage.log"
done
gzip -cn rows.jsonl > rows.jsonl.gz
```

The runner uses Zig 0.17.0 `-j1`, private namespaces and watchdogs. Keep all
attempts; the guest scratch for this record is `~/z167-lab/186-faecd9d1-REV`.
`shasum -a 256 -c SHA256SUMS` in this directory checks archived bytes only.
Not the whole test suite or a release qualification: no x86_64, 6.18.60,
physical NIC, VRF, translated TPROXY, later-worker fault or live VIP transfer
run. This does not settle #165 or the health branch hold.
