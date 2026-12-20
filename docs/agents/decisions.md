# Standing decisions

Decisions the owner has made, newest first. Check here before asking again.
Each entry gives the date, the decision, its scope, and what would reopen it.

## 2026-12-20: delivery graph for the cell architecture spec

- **Decision.** The owner approved the 26 vertical slices of [Issue 167](https://github.com/cyljacky02/zl4/issues/167),
  their 34 direct blocking edges and seven initial entry points (01, 02,
  07, 16, 19, 22, 25). Slice 18 depends directly on 16 and 17; 15 is
  already required through 17. The gates order outcomes, not a requirement
  to finish every ticket in one gate before starting the next.
- **Scope.** Publish as GitHub sub-issues with native dependencies and the
  `ready-for-agent` label. The spec's policy and release gates still apply.
- **Reopen when** a slice cannot be independently verified as scoped, or
  integration reveals a missing or unnecessary prerequisite.

## 2026-12-20: acceptance seams for the cell architecture spec

- **Decision.** The owner approved Process / Wire as the final acceptance
  seam. Use the existing Worker Dispatch seam for deterministic I/O schedules
  and a new Plan / Admission seam for capacity and policy decisions. Neither
  supporting seam substitutes for the real process and independent peers.
- **Scope.** [Issue 167](https://github.com/cyljacky02/zl4/issues/167),
  including isolation of Data, Control and Recovery. Publication does not
  change the Kernel floor, approve a migration default or authorize a merge.
- **Reopen when** a required observable outcome cannot be tested through
  these three seams or the product's externally promised behavior changes.

## 2026-12-19: design from zero installed base

- **Decision.** The owner confirms there are no production users. For the
  architecture proposal, challenge existing assumptions and ADRs, including
  dropping older kernels or replacing the implementation entirely. Backward
  compatibility is not a design requirement for this evaluation.
- **Scope.** Design alternatives only. This does not select a replacement
  kernel policy, approve a rewrite or change a release or issue decision.
- **Reopen when** a deployment or compatibility commitment needs preserving.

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
