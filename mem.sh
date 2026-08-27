#!/bin/bash
source /home/claude/bench/run.sh
p=$1; n=$2
stopall; start_backend; start_proxy $p
base=$(rss_of $p)
(setsid nohup /home/claude/bench/bench idle $(port_of $p) $n >/tmp/idle.log 2>&1 </dev/null &)
sleep 7
held=$(grep -o '[0-9]* connections held' /tmp/idle.log | cut -d' ' -f1)
after=$(rss_of $p)
echo "$p n=$n held=${held:-?} base=${base}kB after=${after}kB delta=$((after-base))kB"
pkill -9 -f "bench idle"; stopall
