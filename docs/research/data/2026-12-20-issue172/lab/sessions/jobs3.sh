#!/usr/bin/env bash
cd /var/folders/9_/vxl2lwrd4hdbydlxjsttysh00000gn/T/pi-agent-613b1528-fcf7-4fe-51b98f3c || exit 1
L=docs/research/data/2026-12-20-issue172/lab/lab.sh
step() { echo "== $* $(date -u +%FT%TZ)"; "$@" 2>&1 | grep -v '^tar:' | tail -${TAILN:-14}; echo "-- rc=${PIPESTATUS[0]}"; }
for i in 1 2 3; do step $L wire adaptf091af3 rec-adapter-$i; done
for i in 1 2; do TAILN=6 step $L wire base4ca9552 rec-base-$i; done
for m in evict-first leak-socket count-twice flow-ledger no-sq-check no-buffer-check no-up-check; do
  TAILN=8 step $L wire mut-adapter-$m rec-mut-$m
done
for i in 1 2; do step $L wire adapt-latest rec-adapter-latest-$i; done
echo ALLDONE
