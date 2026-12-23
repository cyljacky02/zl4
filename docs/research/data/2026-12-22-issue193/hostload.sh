#!/bin/bash
# The host's load beside one counted set, by a process on the host and outside every guest (the contract, "The host's load").
# macOS; one line per sample: the epoch second and what `sysctl -n vm.loadavg` says.
#
#   hostload.sh LOG          first waits until the one-minute load has been under 3.0 for ten minutes. Until then the samples are
#                            in LOG.waiting, which begins again at each one that is not. Then LOG appears, with those ten minutes
#                            in it: the set may start. From there on a sample every 10 s, whatever it says, until SIGTERM, and
#                            one last one. LOG must not exist. SIGTERM says that the set is complete: the log is sealed.
#                            Without it, when the process that started it is gone, the log ends there, not sealed: it must
#                            not go on beside a set that nobody follows.
#   hostload.sh LOG seal     seals such a log as it is, for a set that was complete all the same.
#   hostload.sh LOG last     one more sample at the end of such a log, so that the gap shows, and seals it as interrupted: for a
#                            set that was not complete, and for no other. `qualify.py verdict` asks the set's rows.
#
# The seal is LOG.seal: the log's SHA-256, and `complete` or `interrupted`. A log is sealed once, and a sealed one is not touched
# again: neither command takes it, and the verdict refuses a log that is not as it was sealed.
# `qualify.py load LOG` says whether the set is void.
set -uo pipefail
export LC_ALL=C
log=$1
started_by=$PPID
alone() { [ "$(ps -o ppid= -p $$ | tr -d ' ')" != "$started_by" ]; }
sample() { echo "$(date +%s) $(sysctl -n vm.loadavg)" >> "$1"; }
seal() { echo "$(shasum -a 256 < "$log" | cut -d' ' -f1) $1" > "$log.seal.new" && mv -n "$log.seal.new" "$log.seal" && chmod a-w "$log" "$log.seal"; }
if [ -n "${2-}" ]; then
  [ -s "$log" ] || { echo "no log $log" >&2; exit 2; }
  [ ! -e "$log.seal" ] || { echo "$log is sealed" >&2; exit 2; }
  ! pgrep -f "hostload.sh $log\$" > /dev/null || { echo "$log is still being written" >&2; exit 2; }
  case $2 in seal) seal complete ;; last) sample "$log"; seal interrupted ;; *) echo "no command $2" >&2; exit 2 ;; esac
  exit
fi
[ ! -e "$log" ] || { echo "$log is there" >&2; exit 2; }
wait=$log.waiting; : > "$wait"
while :; do
  ! alone || exit 1
  sample "$wait"
  # Not under 3.0, or a pause of its own: the ten minutes begin again.
  if awk 'END { exit !($3 < 3.0 && (NR == 1 || $1 - before <= 60)) } { if (NR > 1) before = last; last = $1 }' "$wait"; then
    if awk 'NR == 1 { first = $1 } END { exit !($1 - first >= 600) }' "$wait"; then break; fi
  else
    tail -n 1 "$wait" > "$wait.new"
    awk '{ exit !($3 < 3.0) }' "$wait.new" || : > "$wait.new"
    mv "$wait.new" "$wait"
  fi
  sleep 10
done
nap=
trap 'kill "$nap" 2> /dev/null; sample "$log"; seal complete; exit 0' TERM
mv "$wait" "$log"
while :; do sleep 10 & nap=$!; wait "$nap"; ! alone || exit 1; sample "$log"; done
