# #169 native UDP candidate on #162: source recipe (for #170)

The `udp` rows in this record (`out-c2fb48ca`, `out-c695b76f`,
`out-c695b76f-sendres`, `out-on162-wip1`) ran a build of the #169 fix on top
of the #162 native UDP `health_send` checker. That build is **not merged**:
#162 is on hold and its overlay stays off integration and off GitHub. This
directory keeps its source reproducible from published history alone.

- Base: `91636a3` ("docs: a wrong DOWN under overload, measured; x86_64
  receipts from GitHub Actions"), published on
  `origin/cyljacky02/health-active-checks-are-tcp-connects-so-health`.
- Overlay: [`695b76f-on-91636a3.patch`](695b76f-on-91636a3.patch), `git diff
  --full-index 91636a3 695b76f`, minus one accidental file the candidate
  committed (`test/wire/__pycache__/health_evidence.cpython-313.pyc`, a
  Python bytecode cache; nothing reads it, `python3 -B` never writes one).
  sha256 `92cfcf1188070979695473a04844504b338d898dbc647dad90864618ab0c59cc`.
- Files: `README.md`, `src/{health,main,metrics,tcp,upstream}.zig`,
  `test/wire/health_evidence.py` (adds the `udp` scenario),
  `test/wire/run-health-evidence.sh`.
- `695b76f` is `2fb48ca` plus `zig fmt` only; the rows name the commit they
  were built from.

## Recipe

```bash
git fetch origin cyljacky02/health-active-checks-are-tcp-connects-so-health
git worktree add --detach ../zl4-169-on-162 91636a3
cd ../zl4-169-on-162
git apply --index <integration>/docs/research/data/2026-12-20-issue169/native-udp-162/695b76f-on-91636a3.patch
git write-tree        # 2a91888930412ec7ae9988c80392f4c80291bdef
zig build --release -Dcommit=695b76f -j1
bash test/wire/run-health-evidence.sh zig-out/bin/zl4 <out> evidence:ABC evidence:CBA descriptors:AB sendres:AB udp:AB
```

The applied tree `2a91888...` equals the tree of `695b76f` except for the
`.pyc` above (`git diff --cached --stat 695b76f` in that worktree lists only
the cache file). A run on a guest goes through the
same isolation as the rest of this record (fresh netns, only `lo`, 32-port
range, driver and zl4 non-root with `no_new_privs`, `timeout`, the guest's
exclusive timing lock).

## Not shown

The patch is the candidate as tested, not a reviewed change: whether #169's
UDP evidence lands with #162, after it, or differently is #170's decision.
Rebasing onto current integration (which has #168 and #175) is untested.
