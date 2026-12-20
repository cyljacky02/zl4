#!/usr/bin/env bash
# Final #172 record jobs, sequential; each guest step takes the exclusive lab lock itself.
cd /var/folders/9_/vxl2lwrd4hdbydlxjsttysh00000gn/T/pi-agent-613b1528-fcf7-4fe-51b98f3c || exit 1
L=docs/research/data/2026-12-20-issue172/lab/lab.sh
step() { echo "== $* $(date -u +%FT%TZ)"; "$@" 2>&1 | grep -v '^tar:' | tail -${TAILN:-14}; echo "-- rc=${PIPESTATUS[0]}"; }
# 1. wire: adapter x3, baseline x2 (both orders each)
for i in 1 2 3; do step $L wire adaptf091af3 final-adapter-$i; done
for i in 1 2; do TAILN=8 step $L wire base4ca9552 final-base-$i; done
# 2. Worker Dispatch: whole suite on the product branch and on the adapter
step $L unit unit-product /tmp/z172acc/product "$(git rev-parse --short HEAD)"
step $L unit unit-adapter /tmp/z172acc/recipe/adapter-f091af3 f091af3
# 3. negative controls: wire against adapter mutants, unit (mini) against product mutants
for m in evict-first leak-socket count-twice flow-ledger no-sq-check no-buffer-check no-up-check; do
  step $L build mut-adapter-$m /tmp/z172acc/mut/adapter-$m "f091af3+$m"
  TAILN=12 step $L wire mut-adapter-$m mutwire-$m
done
step $L mini mini-product /tmp/z172acc/product "$(git rev-parse --short HEAD)"
for m in evict-first leak-socket count-twice flow-ledger no-sq-check no-buffer-check no-up-check; do
  step $L mini mutunit-$m /tmp/z172acc/mut/product-$m "product+$m"
done
echo ALLDONE
