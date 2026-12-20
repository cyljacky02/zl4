set -u
D=$HOME/z167-lab/170-diag1; : > $D/inner.lock
C=/home/bread.guest/z167-lab/170-final-393dc21-1797771704-171591/zl4-393dc21
B=/home/bread.guest/z167-lab/170-base-ec2db20-1797771204-170279/zl4-ec2db20
ZL4_TIMING_LOCK=$D/inner.lock bash $D/wire/run-health-evidence.sh $C $D/cand evidence:ABC evidence:CBA
ZL4_TIMING_LOCK=$D/inner.lock bash $D/wire/run-health-evidence.sh $B $D/base evidence:ABC
