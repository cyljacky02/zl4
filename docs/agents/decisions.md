# Standing decisions

Decisions the owner has made, newest first. Check here before asking again.
Each entry gives the date, the decision, its scope, and what would reopen it.

## 2026-12-19: wildcard UDP source-address preservation (ADR-0029, Issue 149)

- **Decision.** The owner accepted the four design consequences of ADR-0029
  as recommended and authorized opening the pull request for Issue 149 (with
  automatic closure on merge) and posting its selected follow-up comments and
  issues:
  1. Wildcard UDP listeners use `SENDMSG` with `Session.from` (36 B; all UDP
     sessions grow from 112 to 144 B) and per-SQE `reply_msgs` (72 B/SQE on
     wildcard workers); bound listeners keep plain `SEND`.
  2. Wildcard UDP max request payload shrinks by 28 B (`0.0.0.0`) or 68 B
     (`[::]`) rather than introducing a second buffer geometry in the ring.
  3. `[::]` sets `IP_FREEBIND` so routed IPv6 prefixes work, accepting that
     replies to a removed IPv6 address continue leaving from it (and refresh
     `s.last_ms`) until `idle_timeout`.
  4. No configuration knob to disable wildcard source preservation.
  No dedicated rented-NIC benchmark gates Issue 149; the two stopped VMs
  (`z149-floor`, `z149-next`) stay until merge and are deleted afterwards.
- **Scope.** Wildcard UDP listeners and the Issue 149 branch/follow-ups only
  (not a general permission to open future pull requests or file future
  issues). `proxy_protocol` remains refused on UDP (#150), and post-exit UDP
  listener retention is tracked separately on #142.
- **Reopen when** a real-NIC measurement shows >10% CPU/reply overhead, a
  deployment requires the 28/68 B request headroom without raising
  `buffer_size`, replies sourced from a moved IPv6 VIP cause operational
  harm, or #150 requires a different reserved-bytes layout.

## 2026-12-18: `proxy_protocol` is refused on a UDP listener

- **Decision.** zl4 does not start when a `listen udp` block sets
  `proxy_protocol`. It says why and exits with status 2.
- **Why.** The specification's 2026-04-27 revision requires the header in
  front of the payload in every datagram. zl4 sent it once per session, as a
  datagram of its own, and dnsdist 2.0.2 then answered none of the queries
  relayed that way
  (`docs/research/2026-12-18-architecture-review-validation.md`).
- **Scope.** UDP listeners only. `proxy_protocol` on a TCP listener is
  unchanged.
- **Reopen when** zl4 sends the specified form, the header in every datagram:
  #150.

## 2026-12-18: the review's unfixed findings are filed as issues

- **Decision.** The findings of the 2026-12-18 review validation that
  `fix/whole-datagrams-and-honest-lifecycle` does not fix are filed as GitHub
  issues, and the branch is opened as a pull request as it stands. Merging it
  stays the owner's step.
- **Done.** Issues #149 to #156, and comments on #102, #131, #132 and #147.
- **Scope.** That review and that branch. It is not a general permission to
  file issues or open pull requests.
- **Reopen when** a later review produces findings: ask again.
