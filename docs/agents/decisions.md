# Standing decisions

Decisions the owner has made, newest first. Check here before asking again.
Each entry gives the date, the decision, its scope, and what would reopen it.

## 2026-12-21: service contracts and comparison scope for #167

These are requirements for the candidate, not claims about what a build
already supports.

- **UDP (#162, #173, #187).** Never deliver to a different recipient. Refuse
  service when ownership cannot be established. Keep existing opaque flows
  pinned; a DOWN observation alone does not authorize movement. Only an
  explicit policy for a replaceable service may allow a move. Do not replay
  work of uncertain execution. Reopen the supported envelope only with a
  separately approved end-to-end lifetime and resource contract or a
  verifiable identity supplied by cooperating peers.
- **Startup and stop (#151, #166, #177–180, #191).** Configured health and
  stats, signal handling and required socket semantics must work before
  serving. Only named best-effort tuning may degrade, with a diagnostic.
  Require full membership for plans relying on fixed capacity; retain
  explicit partial-start reporting for other eligible plans. Keep the
  cooperative endpoint claim. Keep the serving group stable for supported
  policy updates. Bound unsuccessful stop independently of worker grace;
  the process deadline is not set here. Reopen for an explicit degraded
  mode, a stronger deployment fence or a different availability contract.
- **Evidence (#184–185, #193).** Authorize one new predeclared local
  comparison on existing lab resources: direct retention, socket tuning
  and bounded detachment, plus a separate matched comparison of one and
  two processes using the existing binary. Preserve the previous verdict.
  No new engine, supervisor framework or shipping default is selected.
  Reopen selection on matched peer and total-cost evidence. A release
  workflow run still needs separate authorization on a frozen candidate.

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
