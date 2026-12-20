# One exclusive lock hold: integrated baseline + merged candidate.
set -u
I=$HOME/z167-lab/170-inputs; Z=$1; c=$2
out=$(bash $I/guest-run.sh base-ac4757f ac4757f $I/tree-ac4757f.tgz $Z none); echo "$out"
base=$(echo "$out" | awk '/^RUN_DIR/{print $2}')/zl4-ac4757f
out=$(BASELINE=$base bash $I/guest-run.sh merged-$c $c $I/tree-$c.tgz $Z all); echo "$out"
dir=$(echo "$out" | awk '/^RUN_DIR/{print $2}')
bash $I/session-evrep.sh $base $dir/zl4-$c $dir/src 3
if [[ ${PRE169:-0} == 1 ]]; then
  out=$(bash $I/guest-run.sh base-dba2290 dba2290 $I/tree-dba2290.tgz $Z none); echo "$out"
  pre=$(echo "$out" | awk '/^RUN_DIR/{print $2}')
  : > $pre/inner.lock
  ZL4_TIMING_LOCK=$pre/inner.lock bash $dir/src/test/wire/run-health-evidence.sh $pre/zl4-dba2290 $pre/out-evidence-newdriver | sed 's/^/pre169 /'
fi
if [[ ${MUT:-0} == 1 ]]; then
  for m in noreserve declorder nointerrupt; do
    mkdir -p /tmp/170mut-$$ && rm -rf /tmp/170mut-$$/* && tar -xzf $I/tree-$c.tgz -C /tmp/170mut-$$
    ( cd /tmp/170mut-$$ && patch -p0 -s < $I/$m.diff && tar -czf $I/tree-mut-$m-$c.tgz . )
  done
  rm -rf /tmp/170mut-$$
  bash $I/guest-run.sh mut-noreserve-$c mut-noreserve $I/tree-mut-noreserve-$c.tgz $Z turns many:fwd:BQ many:rev:QB
  bash $I/guest-run.sh mut-declorder-$c mut-declorder $I/tree-mut-declorder-$c.tgz $Z turns scarce:fwd:BQ scarce:rev:BQ
  bash $I/guest-run.sh mut-nointerrupt-$c mut-nointerrupt $I/tree-mut-nointerrupt-$c.tgz $Z turns stop:fwd:BQ stop:fwd:QB stop:rev:B
fi
