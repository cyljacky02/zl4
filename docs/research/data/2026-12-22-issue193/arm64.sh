#!/bin/bash
# The arm64 suites of #193 in one disposable laboratory guest, as its ordinary user (passwordless sudo):
#
#   arm64.sh BIN_DIR SOURCE.tar COMMIT KERNEL OUT_DIR product|timed|adapter...
#
# BIN_DIR holds build.sh's zl4 and zl4-adapter, SOURCE.tar is `git archive COMMIT`, KERNEL is the version without its suffix.
# Each set runs as the CI lane does (.github/process-wire-guest.sh), in a private mount namespace and under the guest's timing
# lock for its whole length, and leaves OUT_DIR/<set>.tar.gz for `qualify.py verdict`. Nothing is overwritten. What it prints
# is no verdict.
set -uo pipefail
bin=$(realpath "$1") tar=$(realpath "$2") commit=$3 kernel=$4 out=$5; shift 5
[[ $(uname -r) == "$kernel"[-+]* && $(uname -m) == aarch64 ]] || { echo "this is $(uname -rm)" >&2; exit 2; }
mkdir -p "$out"; out=$(realpath "$out")
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir "$t/tree"; tar -xf "$tar" -C "$t/tree" || exit 2
for set in "$@"; do
  zl4=$bin/zl4 only=() minutes=90
  case $set in product) ;; timed|adapter) only=(--only "$(python3 -IB "$t/tree/.github/qualify.py" suites "$set")") ;; *) echo "no set $set" >&2; exit 2 ;; esac
  [ "$set" != adapter ] || zl4=$bin/zl4-adapter
  if [ "${only[1]-x}" = '' ]; then echo "$set: none of its suites is in this tree"; continue; fi
  [ ! -e "$out/$set.tar.gz" ] || { echo "$out/$set.tar.gz is there" >&2; exit 2; }
  version=$("$zl4" -V)
  [[ $version == *"($commit)"* ]] || { echo "$zl4 is not of $commit: $version" >&2; exit 2; }
  mkdir -p "$t/$set/$kernel"
  echo "$(date -u +%FT%TZ) $set ${only[1]-every suite of the lane}"
  flock -x -w 7200 "${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}" sudo -n unshare -m --propagation private \
    bash "$t/tree/.github/process-wire-guest.sh" "$zl4" "$(sha256sum "$zl4" | cut -d' ' -f1)" "$commit" "$kernel" aarch64 "$t/$set" "$(id -u)" "$(id -g)" \
    "--lab-suffix=${version#*"($commit)"}" "${only[@]}" --minutes "$minutes" > "$t/$set/$kernel/console.log" 2>&1 < /dev/null
  echo "$(date -u +%FT%TZ) $set exit $?"; grep -E '^FAIL|::error::|process-wire .* problems' "$t/$set/$kernel/console.log" | head -40
  sudo -n rmdir /run/zl4-process-wire
  tar -czf "$out/$set.tar.gz" -C "$t/$set" "$kernel" && sha256sum "$out/$set.tar.gz"
done
