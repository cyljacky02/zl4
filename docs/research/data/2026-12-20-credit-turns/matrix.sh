set -u
cd ~/z167-lab/$1
BASE=base/zig-out/bin/zl4; FIX=$3/zig-out/bin/zl4
OUT=ev/matrix-$2.jsonl
cases=(
"credit --burst stop"
"credit --burst live"
"credit --burst stop --geometry default"
"credit --burst live --geometry default"
"credit --paced"
"credit --burst stop --free 1"
"fair --burst stop --first short"
"fair --burst stop --first long"
"fair --burst stop --first short --waiters 8"
"fair --burst stop --first long --waiters 8"
"fair --burst stop --first short --waiters 8 --paced"
"fair --burst stop --first long --waiters 32 --geometry default"
"fair --burst stop --first short --waiters 32 --geometry default"
"fair --stream --batch 16 --rate 500 --first long --waiters 8"
"fair --stream --batch 16 --rate 500 --first short --waiters 8"
"fair --stream --batch 16 --rate 500 --first long --waiters 32 --geometry default"
"fair --stream --batch 16 --rate 500 --first short --waiters 32 --geometry default"
"fair --stream --rate 1000 --first long --waiters 8"
"zero --burst stop"
"zero --burst stop --geometry default"
"zero --burst stop --window 4"
"nopress"
)
for c in "${cases[@]}"; do
  for b in $FIX $BASE $BASE $FIX; do
    bash bench/wire/credit.sh $OUT $b $c --label "$2" || true
  done
done
echo done
