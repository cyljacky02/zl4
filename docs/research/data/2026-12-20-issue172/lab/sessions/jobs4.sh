#!/usr/bin/env bash
cd /var/folders/9_/vxl2lwrd4hdbydlxjsttysh00000gn/T/pi-agent-613b1528-fcf7-4fe-51b98f3c || exit 1
L=docs/research/data/2026-12-20-issue172/lab/lab.sh
step() { echo "== $* $(date -u +%FT%TZ)"; "$@" 2>&1 | grep -v '^tar:' | tail -${TAILN:-14}; echo "-- rc=${PIPESTATUS[0]}"; }
step $L unit unit-merged2 /tmp/z172acc/merged2 18d09fb
echo ALLDONE
