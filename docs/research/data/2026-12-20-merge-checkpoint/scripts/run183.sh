set -u
S=/home/bread.guest/z167-lab/ckpt-119bc9d-suite-1797769365-294060
[[ $(uname -r) == 6.12.115+deb13.1-cloud-arm64 && $(</proc/sys/kernel/random/boot_id) == 7d8c4f7b-e26b-4c53-a16b-7c985cfe129b && $(id -u) != 0 ]] || exit 2
D=/home/bread.guest/z167-lab/ckpt183-119bc9d-$(date +%s)-$$
mkdir -p "$D/ev" && cd "$D"
FIX=$S/out/bin/zl4
echo "dir=$D"; sha256sum "$FIX" "$S/src/bench/wire/credit.py" "$S/src/bench/wire/credit.sh"; "$FIX" -V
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
"zero --burst stop --waiters 40"
"zero --burst stop --waiters 40 --geometry default"
"nopress"
)
for c in "${cases[@]}"; do
  bash "$S/src/bench/wire/credit.sh" ev/rows-119bc9d.jsonl "$FIX" $c --label ckpt119 2>> ev/status.log || true
done
echo "done $(date)"
