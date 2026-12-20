# #175 endpoint claims: Process / Wire receipts

The driver is `test/wire/endpoint_claim.py`, run by `test/wire/endpoint_claim.sh`. It reuses the proxy launcher, config writer and TCP recorder from `test/wire/plan_wire.py` (#174). Each case runs in its own fresh network namespace (`sudo unshare -n`) that has only `lo`. The driver and every proxy run as the calling user, with no capabilities and `no-new-privs`, under a 90 s watchdog. Every proxy runs under `strace -f -e trace=bind`. `lab175.sh` is the lane that produced these directories. It builds, runs the wire suites and runs the unit suite, all under one exclusive `/tmp/zl4-167-timing.lock` per guest, with Zig 0.17.0 and `-j1`. `python3 -B derive.py --check` recounts every row below from its observations, checks that each row names the binary and boot in its run's `identity.txt`, and checks each outcome against the expected one. It exits 0.

## Identity

| Dir | Guest, kernel, boot | Source | Binary sha256 |
|---|---|---|---|
| `z149-next/red3-8dfb1d2` | z149-next `6.18.68-061868-generic` aarch64, `ee87f85e` | `git archive 8dfb1d2` plus the final driver | `04565427…cf60` |
| `z149-next/m568c1d0` | same | `568c1d0`: the claim commit `da3e78f` merged with integration `6b446b5` | `44b0bf5f…a7bd7` |
| `z156-floor/red3-8dfb1d2` | z156-floor `6.12.115+deb13.1-cloud-arm64`, `7d8c4f7b` | as above | `27df54d2…6c44` |
| `z156-floor/m568c1d0` | same | as above | `74542796…16dc` |

The builds are native `--release` builds (`-Dcommit=` names the source). The driver sha256 is `ab92d720…2ba9` in all four runs.

## Contract

- **refuse.** A real incumbent serves `udp 127.0.0.1:21000`, and 64 persistent tagged clients warm it. Each client uses an unconnected socket with a fixed source port. A cooperating contender with a valid config and its own backend B is then launched while the clients keep sending, until it has exited or 1.2 s have passed. To pass, the contender must exit nonzero by itself without any `AF_INET`/`AF_INET6` `bind()` in strace, and its `[error]` line must name the port and the owner's pid. Every tag sent before, during and after the attempt must be answered exactly once by A, from the address the client contacted. Every client must keep the upstream tuple A saw at warm-up. B must receive nothing, and the incumbent must still hold its claim (`/proc/net/unix` plus `/proc/<pid>/fd`) and exit 0 on SIGTERM. The contender address forms are `127.0.0.1`, `0.0.0.0`, `[::]`, `[::ffff:127.0.0.1]` and `127.0.0.2`. `alias_specific_over_wild` puts the incumbent on `0.0.0.0` and the contender on `127.0.0.1`, and `alias_scoped6` puts the incumbent on `[::1]` and the contender on `[::1%1]`. The same check runs for TCP (`same_port_tcp`) and against the incumbent's `stats` port (`stats_port`, where every metrics scrape must still be served).
- **final_claim_fails.** The incumbent holds udp 21002. The contender declares `udp 21000`, `tcp 21001` and `udp 21002`, so the claim it cannot take is the last one in its order. It must refuse with nothing bound, and say that it released the 2 claims it had taken. No claim on 21000 or 21001 may survive, and a later legitimate run must serve both ports exactly.
- **simultaneous.** Sixteen trials. In each, two runs on ports 21000 and 21001, declared in opposite orders, wait at a shared flock gate and exec zl4 together. Exactly one run serves both ports to its own backend, 16/16 exact on each. The other refuses with nothing bound and names the winner's pid. After the winner stops, the kernel shows the ports retired.
- **withdrawal.** A contender is refused while the incumbent serves. The incumbent is then stopped (exit 0). As soon as it has been reaped, the driver checks that `/proc/net/udp{,6}` has no socket on the port, that a plain bind succeeds and that no claim is held. Only then does a successor with backend B start. All 64 original clients get exact replies from B at the VIP, and the successor holds `@zl4/endpoint/udp/21000`.
- **residual_socket** checks that a freed claim is not taken as proof of retirement. A same-user `SO_REUSEPORT` socket R stays bound to the port while holding no claim, which is what a predecessor's unretired listener looks like. zl4 must refuse: no `bind()` may succeed, the error must say `ADDRINUSE`, R must answer every tag and A must receive nothing.
- **Controls.** `other_port` (udp 21001) and `cross_proto` (tcp 21000 beside the udp incumbent) must serve their own 16 exchanges exactly without disturbing the incumbent's clients or tuples. `limit_after_start` records the documented limit: after zl4 has bound, a same-user process that takes no claim can still join its group.

## Results (`derive.py`)

| Case | Baseline 8dfb1d2, 6.18 / 6.12 | Candidate 568c1d0, 6.18 / 6.12 |
|---|---|---|
| `same_port_udp` | contender serves; A/B 1902/1989 and 1847/2045; 15 and 15 clients changed tuple | refused rc 1; B 0; 0 tuples changed |
| `alias_scoped6` (`[::1%1]` vs `[::1]`) | A/B 1745/2179 and 2029/1997; 12 and ≥16 changed | refused; B 0 |
| `alias_specific_over_wild` | B took 3580/3747 and 3540/3700 | refused; B 0 |
| `alias_wild4`, `alias_wild6`, `alias_mapped`, `conservative_other_addr` | contender binds and serves (rc 0) but receives none of the incumbent's tags: the incumbent's more specific or same-family socket wins | refused; B 0 |
| `same_port_tcp` | A/B 859/892 and 1059/1040 | refused; A 444 and 568, B 0 |
| `stats_port` | the kernel refuses the bind (the stats socket has no `SO_REUSEPORT`), but after bind attempts and without naming an owner | refused before any bind; every scrape served |
| `final_claim_fails` | contender binds all three; 1911 and 2021 tags diverted; ≥16 tuples changed | refused, "the 2 claims taken before it were released"; later run serves 21000/21001 |
| `simultaneous` | both runs serve in 16/16 trials on each kernel | one winner per trial; winners `yyyyxxxyyxyyyyxy` and `yxyxyyxxxyxyxyyx` |
| `withdrawal` | early contender serves (A/B split) | refused; at reap 0 sockets and 0 claims; successor 64/64 exact |
| `residual_socket` | zl4 joins R's group: A got 2357 and 2221 tags | refused with ADDRINUSE; A 0, R all |
| `other_port`, `cross_proto` | pass (control) | pass |
| `limit_after_start` | R joined, answering 20/64 and 22/64 | R joined, answering 23/64 and 19/64: the claim does not fence other programs |

Changed-tuple lists in rows are capped at 16 entries, so the true count may be higher where the table says ≥16. In the baseline counterexamples `missing` is 0: a diverted datagram is answered, but by the wrong backend. That shows up as `wrong` replies and B receipts, not as loss.

## Regression on the candidate (568c1d0)

| Suite | 6.18.68 | 6.12.115 |
|---|---|---|
| `plan_wire.sh` (#174), all cases | 28/28 | 28/28 |
| `control_retirement.sh --rounds 3` (#189). Each round starts a new zl4 in the same namespace once the last one has exited, so it also exercises the claim and the residual check on reuse. | 18 case rows, 0 violations, 0 precondition failures | same |
| `udp_source_exhaustion.sh small` (#168), both orders | 2/2 | 2/2 |
| `udp_local_refusals.sh` (#188) | 1/1 | 1/1 |
| `udp_accounting.sh` cohort, local_connect, delayed (#188) | exit 0 each | exit 0 each |
| `zig build test -j1 --release` in a private netns | 1279/1371, 92 skipped | 1273/1371, 98 skipped |

The skip counts match the #174 record for each kernel. The 30 new tests are the 5 `claim.zig` cases in each of the 6 test binaries.

## Kernel ground truth for the claim's scope

`netns_probe.sh` uses no zl4. Python holds `\0zl4/endpoint/udp/21000` in a private network namespace. A second bind of the name from the same namespace fails with `Address already in use`, and from a fresh namespace it succeeds (`*/netns_probe.json`, both kernels). The claim is therefore exactly as wide as the port it stands for.

## Limits

- One arm64 VM per kernel and one run per case. This is not release qualification, and nothing here ran on x86_64.
- The claim coordinates cooperating zl4 runs only. `limit_after_start` shows a same-user process joining the group after zl4 has bound. Any program can also squat a claim's name and block zl4 from starting. Nothing applies across hosts or network namespaces. Exclusive ingress needs a deployment control: a dedicated network namespace, another user, or a firewall.
- The residual check is a plain bind at one instant. It catches a socket that is still bound when the run starts. It does not stop one that binds later, and it does not see a socket in another namespace.
- In these runs the kernel never kept a socket after a clean exit (`withdrawal`: 0 sockets at reap). The residual case is therefore emulated with a Python socket, not observed from a crashed zl4.
- The key is the transport and port alone, which is conservative. Two runs on disjoint addresses of one port (`conservative_other_addr`) are refused, although the kernel would keep them apart. A configuration that ran one zl4 per VIP on a shared port must now use one run with several listeners, or separate namespaces. The `reuseport` case of `bench/shared.sh`, which runs W zl4 processes on one port, needs a binary from before this change.
- A refused start exits with status 1, not 2. The configuration is valid; the port is taken at this moment, so a supervisor's retry is reasonable.
