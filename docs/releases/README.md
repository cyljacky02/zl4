# Releases

Each release's notes live here as `<version>.md`, where the version is
`build.zig.zon`'s. `release.yml` uses the file as the release's description
and ships it in the archive as `RELEASE-NOTES.md`.

- [1.0.0-beta.1](1.0.0-beta.1.md): the first test release; a pre-release, not for production.

A version with a hyphen, such as `1.0.0-beta.2`, is a pre-release.

## Cutting a release

1. In one PR, set `.version` in `build.zig.zon` and add `<version>.md` here.
2. After it merges, dry-run on `main`, so that a problem shows before the tag
   exists:

   ```
   gh workflow run release.yml --ref main
   ```

   It builds one candidate, checks `zl4 -V`, runs test.yml's self-tests and
   six lanes, and checks the candidate at independent peers on both pinned kernels before
   packaging that same binary. Nothing is published.
3. Tag the commit the dry run passed on, and push the tag:

   ```
   git tag -a v<version> -m "zl4 <version>" <commit>
   git push origin v<version>
   ```

   `release.yml` runs again for the tag: the same tests and build, then a
   **draft** release with the archive and `SHA256SUMS` attached, marked as a
   pre-release when the version has a hyphen.
4. Read the draft, then publish it.

## What authorizes packaging

`release.yml` builds once. Its read-only build job passes the SHA-256 and a
single candidate artifact to the reusable correctness workflow. All six
lanes must pass Zig accounting: `.github/zig-suites.tsv` pins each suite and
one identifying case, the replay checks every outcome and the existing named
skip policy still applies. This is supporting evidence, not a wire test.

The two fast VM lanes additionally run `.github/wire-lane.sh` against the
downloaded candidate on 6.12.115 and 6.18.60. Only namespace setup runs as
guest root. Each lane uploads raw attempts even on failure (`wire-<attempt>-<kernel>`;
setup output is under `correctness-<kernel>-fast-<attempt>`). The packaging
job checks the candidate digest again and runs `.github/release-gate.py`
against `.github/release-evidence.tsv` before writing the archive. It never
rebuilds, uses a checked-in receipt, or falls back to standalone `test.yml`.
After a failed run, rerun **all jobs** so every artifact belongs to the same
run attempt.

The manifest cannot narrow a release. Beyond the rows it holds, the gate
requires:

- lanes that are exactly the pinned kernels in `test.yml`'s matrix;
- cases that are exactly those `.github/wire_case.py` lists and runs;
- the `udp` and `tcp` suites and the four planted controls (wrong recipient,
  altered payload, missing pressure, absent workload), which the gate names
  itself, whatever the other two files say.

- `test.yml`'s `self-tests` job as it is, in no matrix and on no condition,
  and in `.github/self-tests.sh` every self-test and canary the gate names.
  Their fixtures spell out the lanes and cases, so they fail when two of the
  files above drop the same one together. The job is in the workflow a
  release calls, so that failure stops the release.

So a kernel pin change updates the workflow matrix, the manifest and the
fixtures of the gate, producer and packaging self-tests together; a new case
updates `wire_case.py`, the gate's check of its observations, the manifest
and the fixtures. A lab manifest for other
kernels no longer passes; the gate still accounts for its evidence and
reports each problem. The seven named peer cases and controls are not the
full #193 qualification matrix.

`test.yml` can also run every Process / Wire suite of `test/wire` on x86_64
and both pinned kernels, when a standalone dispatch asks for it
(`-f process_wire=true`, `.github/process_wire.py`). That is correctness
evidence for a branch. It builds its own binary, which names the full commit
id, and neither makes nor reads anything this workflow ships or checks.

The archive holds `zl4`, `LICENSE` (Apache-2.0), `zl4.conf.example`,
`README.md` and the notes. `zl4` is a static x86_64-linux
executable for the baseline x86_64 CPU, built with every build option at its
default, so `zl4 -V` prints only the version and the commit.
