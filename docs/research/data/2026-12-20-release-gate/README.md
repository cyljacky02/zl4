# Release gate: live Process / Wire receipt (#192)

**Historical run at `ad7362a`.** See the [follow-up](followup/README.md)
for the connected workflows, stricter accounting and new live receipts.
The scope limitations below describe this original run.

**Since then the gate requires a release's full coverage:** exactly the
kernels in `test.yml`, every case `wire_case.py` runs, and the four planted
controls. Recounted today, every receipt here also fails for its lanes. The
exit 0 results below and in the follow-up are what the gate of that revision
said; they never qualified a release.

What #192 asks: a release decision that depends on complete, attributable
outcomes of the candidate binary itself, never on aggregate counts, a
successful wrapper, a source revision alone, or a historical recount.

The entry point is `.github/release-gate.py`. Its fixtures are in
`.github/release-gate-test.sh` (synthetic, plus the captured receipt below).
The producer is `.github/wire-lane.sh`, which runs `.github/wire_case.py` once
per manifest case in a fresh network namespace.

## Where and what ran

- Guest `z156-floor` (Lima, Debian 13, 4 vCPU), kernel
  `6.12.115+deb13.1-cloud-arm64`, boot id `7d8c4f7b-e26b-4c53-a16b-7c985cfe129b`,
  Zig 0.17.0. Run directory in the guest:
  `~/z167-lab/192-1797753816-1084/live-ad7362a` (kept).
- Revision `ad7362ad4833714fa026d8434e8de3ffe1858e09`, a clean checkout
  (`live/identity.txt`).
- Command: `flock -s -w 900 /tmp/zl4-167-timing.lock bash live.sh <out>`. The
  console is in `live/live-ad7362a.console`.
- Three candidates of that revision (`live/candidates.sha256`):
  - `lab`: aarch64 at the baseline CPU, release mode. Digest `31e3a39d…`.
  - `release`: x86_64-linux at the baseline CPU, built the way `release.yml`
    builds it. Digest `35fba9ab…`.
  - `debug`: the lab build with `-Drelease=false`.
- Each case ran in its own namespace. Root set up the namespace, and the proxy
  ran as uid 501 with `CapEff` 0 and `NoNewPrivs` 1. Every record reports this
  from the proxy's own `/proc/<pid>/status`. The automatic port range was
  narrowed to 40000-40031 inside the namespace only. Each case had a 90 s
  watchdog. No guest-wide setting was changed.

## Results

`live/gates.txt` holds the real gate's answer to each question:

| Question | Gate |
|---|---|
| Lab manifest, lab candidate, this revision: 7 cases × 2 retained attempts | **exit 0**: "1 lanes, 7 cases, 14 attempts, all of candidate 31e3a39d… (aarch64)" |
| Release manifest (`.github/release-evidence.tsv`), x86_64 release candidate | exit 1: every attempt ran another binary, identified itself with `-Dtarget=aarch64…`, and ran on aarch64; no evidence for lane 6.18.60 |
| Lab manifest, x86_64 release candidate | exit 1: the candidate is built for x86_64, not aarch64 |
| Lab manifest, Debug build of the same revision | exit 1: every attempt ran binary `31e3a39d…`, not the candidate `ebf21956…` |
| Lab manifest, lab candidate, the parent revision | exit 1: every attempt ran revision `ad7362a…`, and the binary's identity names `ad7362ad4833` |

The four planted controls reported their fault in both runs (`live/wire-lane.txt`):
- **wrong recipient**: the decoy backend received all 16 datagrams.
- **altered payload**: a relay before the backend flipped byte 8.
- **missing pressure**: no port was held, and the probe bound port 40011.
- **absent workload**: 0 sent.

The pressure case held 31 ports, and its independent probe got `EAGAIN`.

### Genuine negative outcomes

- `live/neg-mutant/`: a real proxy defect. The build is from this revision
  plus `live/mutant-altered-payload.patch`, which flips one byte of each
  client datagram before the upstream send. Its digest is in
  `live/mutant.sha256`, and it is used as the candidate, so the digest, the
  identity, the kernel and the boot all match. `wire-lane.sh` **exited 0**.
  The gate exited 1 with exactly these errors:
  `6.12.115 udp/exact-recipient attempt 1: FAIL altered-payload, expected PASS`
  and the same for `udp/established-under-port-exhaustion`. TCP and the
  controls were unaffected (`live/neg-mutant.gate`).
- `live/neg-nofile/`: the same lab candidate under `ulimit -n 40`. The
  harness ran out of descriptors in the pressure case. `wire-lane.sh`
  exited 0, and the gate exited 1 with `FAIL harness-error, expected PASS`.
  A harness that cannot complete is never a pass.

### Independent cross-check on a second guest

`live/cross-6.18.68/` comes from guest `z149-next`: kernel
`6.18.68-061868-generic`, boot `ee87f85e-cbb3-4693-b763-9cfcd5366afc`, and its
own Zig 0.17.0. A clean build of `ad7362a` there has the same digest,
`31e3a39d…`, so the binding is to the binary's content and not to the machine
that built it.

Its seven cases gave the same outcomes as the first guest. The gate rejected
those attempts filed as lane 6.12.115 with "booted kernel 6.18.68-061868-generic,
not lane 6.12.115", once for each attempt. It accepted them, unchanged, as
lane 6.18.68 (`lab-6.18.68.tsv`). That is a lab lane, not the required
6.18.60. `console.txt` has the output.

## What this does not establish

- **No release qualification.** The only release target is x86_64-linux.
  This lab has aarch64 guests and one kernel lane, 6.12.115. The receipt
  therefore fails the release manifest, as it should. No x86_64 Process / Wire
  receipt exists. The second required lane, 6.18.60, was not run. The lab's
  6.18 guest boots 6.18.68, which the gate would reject for lane 6.18.60.
- **At this revision, `release.yml` and `test.yml` did not call the gate.** Wiring it in needed
  an x86_64 lane that runs `wire-lane.sh` against the built release binary
  on each required kernel, before the draft step. The follow-up adds this
  wiring without dispatching CI.
- **The Zig suites are not part of the gate.** They are compiled for the
  runner's CPU and do not run the candidate. `account-lane.sh` still accounts
  for them, and now fails a suite that reports FAIL or LEAK and exits 0.
- **The cases are a small first set**: UDP exact recipient, TCP bytes and
  EOF, and an established UDP flow under port exhaustion. They are not the
  #167 matrix. A recount of this directory by `release-gate-test.sh` is a
  consistency check. It is not a product test.
- **The committed negative is archived evidence.** The binary that made
  `live/neg-mutant` is not in the repository. Recounted as captured, under
  another candidate, every attempt also fails for its binary, so that exit 1
  says nothing about the defect. The self-tests therefore also file the same
  records, and the sound proxy's, under one build's identity, never touching
  what the peers saw or the outcome. `release-gate-test.sh` changes only the
  revision, digest and version lines; the other two also relabel the kernel,
  and the packaging test the architecture. The sound records pass, and the
  defective proxy's fail for what its peers received. That shows the
  gate, `wire-lane.sh` and the packaging command act on a genuine negative.
  It runs no proxy and authorizes nothing.
