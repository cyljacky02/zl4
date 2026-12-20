#!/usr/bin/env bash
cd /var/folders/9_/vxl2lwrd4hdbydlxjsttysh00000gn/T/pi-agent-613b1528-fcf7-4fe-51b98f3c || exit 1
L=docs/research/data/2026-12-20-issue172/lab/lab.sh
step() { echo "== $* $(date -u +%FT%TZ)"; "$@" 2>&1 | grep -v '^tar:' | tail -${TAILN:-14}; echo "-- rc=${PIPESTATUS[0]}"; }
step $L unit unit-merged /tmp/z172acc/merged merged-6b446b5-wip
step $L build adapt-latest /tmp/z172acc/adapt-latest adapter-on-6b446b5
echo ALLDONE
