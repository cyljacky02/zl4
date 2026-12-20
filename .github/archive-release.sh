#!/usr/bin/env bash
# release.yml's only packaging path. Never rebuild or recount a previous
# run: the caller supplies this build's SHA and this attempt's artifacts.
set -euo pipefail
revision=$(git rev-parse HEAD)
[[ $revision == "${GITHUB_SHA:?}" ]] || { echo '::error::wrong release checkout'; exit 1; }
[[ ${CANDIDATE_SHA256:?} =~ ^[0-9a-f]{64}$ ]]
printf '%s  zig-out/bin/zl4\n' "$CANDIDATE_SHA256" | sha256sum -c -
python3 .github/release-gate.py .github/release-evidence.tsv zig-out/bin/zl4 \
  "$revision" "${VERSION:?}" "${1:?missing evidence directory}"

# Fixed order, owner, modes and mtime; no gzip filename or timestamp.
mkdir -p "dist/${NAME:?}"
install -m 0755 zig-out/bin/zl4 "dist/$NAME/zl4"
printf '%s  dist/%s/zl4\n' "$CANDIDATE_SHA256" "$NAME" | sha256sum -c -
install -m 0644 LICENSE zl4.conf.example README.md "dist/$NAME/"
install -m 0644 "${NOTES:?}" "dist/$NAME/RELEASE-NOTES.md"
mtime=$(git log -1 --format=%ct)
tar -C dist --sort=name --owner=0 --group=0 --numeric-owner \
  --mtime="@$mtime" -cf - "$NAME" | gzip -9n > "dist/$NAME.tar.gz"
(cd dist && sha256sum "$NAME.tar.gz" > SHA256SUMS)
tar -tvzf "dist/$NAME.tar.gz"
cat dist/SHA256SUMS
