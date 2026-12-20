# One exclusive lock hold: #169 evidence rows repeated on baseline and candidate.
set -u
base=$1 cand=$2 tree=$3 n=${4:-3}
R=$HOME/z167-lab/170-evrep-$(date +%s)-$$; mkdir -p $R; : > $R/inner.lock
{ date -u +%FT%TZ; uname -a; cat /proc/sys/kernel/random/boot_id; sha256sum $base $cand; } > $R/identity.txt
for i in $(seq 1 $n); do
  for b in base cand; do
    exe=$base; [[ $b == cand ]] && exe=$cand
    ZL4_TIMING_LOCK=$R/inner.lock bash $tree/test/wire/run-health-evidence.sh $exe $R/$b-r$i evidence:ABC evidence:CBA | sed "s/^/$b r$i /"
  done
done
echo "RUN_DIR $R"
