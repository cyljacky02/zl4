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

   It runs test.yml's six lanes, builds the archive, checks `zl4 -V`, and
   keeps the archive as a workflow artifact. Nothing is published.
3. Tag the commit the dry run passed on, and push the tag:

   ```
   git tag -a v<version> -m "zl4 <version>" <commit>
   git push origin v<version>
   ```

   `release.yml` runs again for the tag: the same tests and build, then a
   **draft** release with the archive and `SHA256SUMS` attached, marked as a
   pre-release when the version has a hyphen.
4. Read the draft, then publish it.

The archive holds `zl4`, `zl4.conf.example`, `README.md` and the notes, plus
`LICENSE` once the repository has one. `zl4` is a static x86_64-linux
executable for the baseline x86_64 CPU, built with every build option at its
default, so `zl4 -V` prints only the version and the commit.
