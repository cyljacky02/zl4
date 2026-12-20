#!/usr/bin/env bash
# TCP_INFO clock diagnostic (tcpinfo_probe.py), plain and banner modes. The
# CALLER holds the guest's exclusive timing lock. Each mode runs in a fresh
# netns with only lo, as the calling user, no capabilities, no_new_privs.
#   bash diag-run.sh <inputs dir>
set -uo pipefail
in=$(readlink -f "$1")
D=$HOME/z167-lab/170h-diag-$(date +%s)-$$
mkdir -p "$D"
{ date -u +%FT%TZ; uname -a; cat /proc/sys/kernel/random/boot_id; grep -h 'CONFIG_HZ=\|CONFIG_NO_HZ' "/boot/config-$(uname -r)"; sha256sum "$in/tcpinfo_probe.py" "$(readlink -f "$0")"; } > "$D/identity.txt"
for mode in plain greet; do
  sudo -n timeout --kill-after=5 60s unshare -n bash -ec '
    [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
    ip link set lo up
    cd "$1"
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs python3 -IuB tcpinfo_probe.py "$2"
  ' _ "$in" "$mode" > "$D/$mode.jsonl" 2> "$D/$mode.err"
  echo "$mode exit $? $(tail -1 "$D/$mode.jsonl")"
done
echo "DIAG_DIR $D"
