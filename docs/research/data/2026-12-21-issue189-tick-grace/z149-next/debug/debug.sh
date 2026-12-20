#!/usr/bin/env bash
# under the caller's single exclusive lock
S=$1; cd "$S/debug"
[[ $(cat /proc/sys/kernel/random/boot_id) == ee87f85e-cbb3-4693-b763-9cfcd5366afc ]] || exit 3
echo "== $(date -Is) probe"
python3 -IuB probe.py
for b in fix base; do
echo "== $(date -Is) held_strace $b"
sudo -n timeout -k 5 60 unshare -n bash -ec '
  [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
  ip link set lo up
  exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs python3 -IuB held_strace.py "$1" "$2"' _ "$S/$b/zig-out/bin/zl4" "$S/debug/strace-$b"
grep -v "^\s*$" "$S/debug/strace-$b/log.txt" | grep -E "worker 0|fatal|shutting" 
tail -12 "$S/debug/strace-$b/trace.txt"
done
