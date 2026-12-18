# Standing decisions

Decisions the owner has made, newest first. Check here before asking again.
Each entry gives the date, the decision, its scope, and what would reopen it.

## 2026-12-18: UDP idle semantics are not changed for one-way protocols; #162 waits for its validation

- **Decision.** What "idle" means for a UDP session is not changed in the
  pull request for #156 (#162): a legitimate one-way protocol may never
  produce a backend response. The gap it leaves, a session to a backend that
  never answers living as long as its client sends, is filed on its own as
  #163.
- **Also decided.** #162 is not merged and #156 is not closed until the
  owner has seen: the overload experiment (a wrong DOWN's effect on
  established flows, and recovery), x86_64 and GitHub Actions receipts, and
  that the pull request's head differs from the tested commit in no runtime
  change. The follow-ups #158 to #161 stay out of #162 unless testing finds a
  defect that blocks the merge.
- **Scope.** #162 and #163.
- **Reopen when** the owner has decided on the overload result
  (ADR-0029, "The cost of a wrong DOWN, measured").

## 2026-12-18: `health on` on a UDP listener must name its check, and a DOWN backend loses its flows

- **Decision.** The owner accepted both recommendations of ADR-0029 as
  written ("as recommended"):
  1. zl4 does not start when a `listen udp` block has `health on` (or
     `health_interval`) and neither `health_send` nor `check=` on every
     server. Configurations that started until now are refused.
  2. A UDP session whose backend is DOWN moves to a live backend on its
     client's next datagram. There is no knob.
- **Why.** The TCP connect that such a block was checked with ejected
  healthy UDP backends (#156), and no check that passes on silence is sound.
  Over a rate-limited link 25 of 100 established flows had left a backend 20
  s after its port closed
  (`docs/research/data/2026-12-18-udp-health/README.md`).
- **Risk accepted.** A wrong DOWN now costs live flows their backend. One
  reviewer wanted that opt-in.
- **Scope.** UDP listeners only. A TCP listener's check and its connections
  are unchanged.
- **Reopen when** a deployment is broken by a moved flow that a silent
  backend would not have broken (then it needs a knob and its default), or a
  one-way protocol needs health without a TCP port beside it.

## 2026-12-18: the follow-ups of Issue 156 are filed, and its branch is opened as a pull request

- **Decision.** The four defects found while fixing #156 and left out of it
  are filed as GitHub issues, and the branch is opened as a pull request.
  Merging it, and closing #156, stay the owner's steps.
- **Scope.** That work and that branch. As with the review's findings below,
  it is not a general permission to file issues or open pull requests.
- **Reopen when** later work produces findings: ask again.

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
