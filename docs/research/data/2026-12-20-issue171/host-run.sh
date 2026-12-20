#!/usr/bin/env bash
# Host side of a #171 session: archive a tree, copy it to a guest's private
# inputs directory, run guest-run.sh under ONE exclusive hold of the guest's
# timing lock, and copy the run directory's rows and logs back.
#
#   host-run.sh <vm> <label> <rev|tree-ish> <suites> [rows...]
#
# Env: BASELINE_REV=<rev> builds that revision first (same session, same
# lock hold) and passes its binary as BASELINE. TREE_TGZ=<file> uses a
# prepared tarball (an adapter tree) instead of `git archive <rev>`.
# Must run from the repository root. Results land in
# docs/research/data/2026-12-20-issue171/<vm>/<run dir name>/.
set -euo pipefail
vm=$1 label=$2 rev=$3 suites=$4; shift 4
base=docs/research/data/2026-12-20-issue171
case $vm in
  z149-next) Z=/home/bread.guest/w/zig-aarch64-linux-0.17.0/zig ;;
  z156-floor) Z=/home/bread.guest/z167-lab/zig-aarch64-linux-0.17.0/zig ;;
  *) echo "unknown vm $vm"; exit 2 ;;
esac
in=/home/bread.guest/z167-lab/171-inputs
tmp=$(mktemp -d)
short=$(git rev-parse --short=7 "$rev" 2>/dev/null || echo "$rev")
if [[ -n ${TREE_TGZ:-} ]]; then cp "$TREE_TGZ" "$tmp/tree-$label.tgz"; else git archive --format=tar.gz -o "$tmp/tree-$label.tgz" "$rev"; fi
cp "$base/guest-run.sh" "$tmp/guest-run.sh"
lsh() { limactl shell --workdir / "$vm" "$@"; }
lsh bash -ec 'mkdir -p "$1" && chmod 700 "$1"' _ "$in"
limactl copy "$tmp/tree-$label.tgz" "$tmp/guest-run.sh" "$vm:$in/"
bl=''
if [[ -n ${BASELINE_REV:-} ]]; then
  git archive --format=tar.gz -o "$tmp/tree-base-$label.tgz" "$BASELINE_REV"
  limactl copy "$tmp/tree-base-$label.tgz" "$vm:$in/"
  bl=$(git rev-parse --short=7 "$BASELINE_REV")
fi
cat > "$tmp/session-$label.sh" <<EOS
#!/usr/bin/env bash
# One lock hold: optional baseline build, then the candidate's suites.
set -u
if [[ -n "$bl" ]]; then
  out=\$(bash $in/guest-run.sh base-$label $bl $in/tree-base-$label.tgz $Z none | tail -1)
  echo "BASE \$out"
  rd=\${out#RUN_DIR }; rd=\${rd%% status*}
  export BASELINE=\$rd/zl4-$bl
fi
bash $in/guest-run.sh $label $short $in/tree-$label.tgz $Z $suites "\$@"
EOS
limactl copy "$tmp/session-$label.sh" "$vm:$in/"
set +e
lsh flock -x -w 1200 /tmp/zl4-167-timing.lock timeout --kill-after=10 3600 bash "$in/session-$label.sh" "$@" 2>&1 | tee "$tmp/session.log"
rc=${PIPESTATUS[0]}
set -e
for rd in $(grep -o 'RUN_DIR [^ ]*' "$tmp/session.log" | awk '{print $2}'); do
  name=$(basename "$rd")
  mkdir -p "$base/$vm/$name"
  lsh bash -ec 'cd "$1" && tar --exclude=src --exclude="zl4-*" -czf - .' _ "$rd" | tar -xzf - -C "$base/$vm/$name"
  cp "$tmp/session.log" "$base/$vm/$name/session.log"
done
echo "session exit $rc"
exit "$rc"
