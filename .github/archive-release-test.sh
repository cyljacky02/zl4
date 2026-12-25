#!/usr/bin/env bash
# Exercise the packaging command, not just its gate. Synthetic transport
# fixture only: relabel archived peers to stand in for two x86_64 lanes.
# This neither executes the proxy nor produces a distributable archive.
set -Eeuo pipefail
# A command that fails outside an explicit check ends this test: name it, and
# show what it wrote, since most of them write to a log.
unexpected() { # line, command
  if [ "$BASH_SUBSHELL" != 0 ]; then return; fi
  if [ -s "${work-}/log" ]; then sed 's/::error::/error: /' "$work/log"; fi
  echo "::error::archive-release-test.sh: line $1 failed: ${2%%$'\n'*}"
}
trap 'unexpected "$LINENO" "$BASH_COMMAND" >&2' ERR
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir .github .github/workflows zig-out zig-out/bin evidence
cp "$here"/{release-gate.py,release-evidence.tsv,wire_case.py,archive-release.sh,self-tests.sh} .github/
# Two lanes, so that one can be missing or wrong beside a good one; a release's
# own is one (release-gate-test.sh, own-lanes).
sed 's/^\( *kernel: \)\[runner, .*\]$/\1[runner, 6.12.115, 6.18.60]/' "$here/workflows/test.yml" > .github/workflows/test.yml
sed -i '/^lane	/d; /^target	/a lane	6.12.115\nlane	6.18.60' .github/release-evidence.tsv
export VERSION=0.0.0-fixture NAME=fixture NOTES=notes
touch LICENSE README.md zl4.conf.example notes
git init -q
git add .
git -c user.name=test -c user.email=test@localhost commit -qm fixture
GITHUB_SHA=$(git rev-parse HEAD)
printf '\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x3e\x00fixture' > zig-out/bin/zl4
CANDIDATE_SHA256=$(sha256sum zig-out/bin/zl4 | cut -d' ' -f1)
export CANDIDATE_SHA256 GITHUB_SHA
reject() {
  if bash .github/archive-release.sh evidence > log 2>&1 || ! grep -Fq "$1" log || [ -e dist ]; then
    cat log
    echo "::error::archive did not stop before packaging: $1"
    exit 1
  fi
}
raw="$here/release-gate-test"
file_lane() { # lane, evidence directory under $raw
  local lane=$1 file
  rm -rf "evidence/$lane"
  mkdir "evidence/$lane"
  for file in "$raw/$2/6.12.115"/*.1.log; do
    sed -e "s/^revision .*/revision $GITHUB_SHA/" \
        -e "s/^binary-sha256 .*/binary-sha256 $CANDIDATE_SHA256/" \
        -e "s/^version .*/version zl4 $VERSION (${GITHUB_SHA:0:12})/" \
        -e 's/^arch .*/arch x86_64/' -e "s/^kernel .*/kernel $lane-fixture/" \
        "$file" > "evidence/$lane/${file##*/}"
  done
  (cd "evidence/$lane" && sha256sum -- *.log > SHA256SUMS)
}
file_lane 6.12.115 evidence
reject '6.18.60: no evidence'
# What a proxy built with a one-byte relay defect did to its peers stops the
# packaging of the binary it is filed under; and so does a manifest that
# leaves out the controls, though nothing in the evidence is then missing.
file_lane 6.18.60 neg-mutant
reject '6.18.60 udp/exact-recipient attempt 1: FAIL altered-payload, expected PASS'
file_lane 6.18.60 evidence
cp .github/release-evidence.tsv whole
sed -i '/^case	control	/d' .github/release-evidence.tsv
rm evidence/*/control.*
sed -i '/  control\./d' evidence/*/SHA256SUMS
reject 'the manifest does not name the required case control/planted-wrong-recipient'
mv whole .github/release-evidence.tsv
file_lane 6.12.115 evidence
file_lane 6.18.60 evidence
record=evidence/6.18.60/udp.exact-recipient.1.log
cp "$record" good
sed -i 's/^observe proxy-exit 0/observe proxy-exit 1/' "$record"
(cd evidence/6.18.60 && sha256sum -- *.log > SHA256SUMS)
reject '6.18.60 udp/exact-recipient attempt 1: observations do not establish PASS'
mv good "$record"
(cd evidence/6.18.60 && sha256sum -- *.log > SHA256SUMS)
cp zig-out/bin/zl4 original
printf stale >> zig-out/bin/zl4
reject 'zig-out/bin/zl4: FAILED'
mv original zig-out/bin/zl4
bash .github/archive-release.sh evidence > log
(cd dist && sha256sum -c SHA256SUMS)
tar -xOzf "dist/$NAME.tar.gz" "$NAME/zl4" | cmp - zig-out/bin/zl4
echo 'ok   archive requires both lanes and packages the very same bytes'
