#!/bin/bash
# The comparison, from an arm64 Mac with Lima 2.x. GUEST is a name for a guest of its own.
#
#   compare.sh GUEST up                                        creates it: 4 vCPU, 3 GiB, pinned image and kernel
#   compare.sh GUEST setup ZL4_BINARY COMMIT MAIN CELL         this directory, the frozen binary, those of main (dba2290b) and of the
#                                                              cell version (f2a351e7), NGINX and the load programs
#   compare.sh GUEST smoke [run.py smoke options]              short cells, never counted
#   compare.sh GUEST counted "WHO GRANTED THE WINDOW, WHEN" COMMIT OUT_DIR
#
# `counted` wants the host to itself for about 95 minutes and refuses if this directory has uncommitted changes. It leaves
# OUT_DIR/{rows.jsonl.gz,SESSION.json}, every attempt included, for `qualify.py verdict`.
set -euo pipefail
G=$1 what=$2; shift 2
here=$(cd "$(dirname "$0")" && pwd)
guest() { limactl shell --workdir / "$G" -- "$@"; }
driver=(sudo env "LAB_HOST_NOTE=$(uname -m), load$(uptime | sed 's/.*averages*://'), guests running: $(limactl list --format '{{.Status}}' | grep -c Running)" python3 /opt/zl4-193/repo/harness/run.py)
case $what in
  up)
    limactl create --name "$G" --tty=false "$here/vm/lima.yaml"
    limactl start --tty=false "$G"
    limactl copy "$here/vm/provision.sh" "$G:/tmp/provision.sh"
    guest sudo bash /tmp/provision.sh
    limactl stop "$G"; limactl start --tty=false "$G"; guest uname -a ;;
  setup)
    guest rm -rf /tmp/zl4-193-setup; guest mkdir /tmp/zl4-193-setup
    tar --no-xattrs --no-mac-metadata -C "$here" -cf - harness vm plan.json | guest tar -xf - -C /tmp/zl4-193-setup
    d=/tmp/zl4-193-setup
    limactl copy "$1" "$G:$d/zl4"; limactl copy "$3" "$G:$d/zl4-main"; limactl copy "$4" "$G:$d/zl4-cell"
    guest bash $d/vm/setup.sh $d/zl4 "$2" $d/zl4-main $d/zl4-cell ;;
  smoke) guest "${driver[@]}" smoke "$@" ;;
  counted)
    window=$1 commit=$2 out=$3
    [ -z "$(git -C "$here" status --porcelain -- .)" ] || { echo 'uncommitted changes in the laboratory' >&2; exit 1; }
    [ ! -e "$out/rows.jsonl.gz" ] || { echo "$out has rows" >&2; exit 1; }
    mkdir -p "$out"; status=0
    guest "${driver[@]}" counted --window "$window" --commit "$commit" | tee "$out/console.log" || status=$?
    s=$(sed -n 's/^session \(counted-[^ ]*\)$/\1/p' "$out/console.log" | head -1)
    guest sudo gzip -9c "/opt/zl4-193/out/$s/rows.jsonl" > "$out/rows.jsonl.gz"
    guest sudo cat "/opt/zl4-193/out/$s/SESSION.json" > "$out/SESSION.json"
    exit "$status" ;;
  *) echo "no command $what" >&2; exit 2 ;;
esac
