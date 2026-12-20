set -u
I=$HOME/z167-lab/170-inputs; Z=$1; c=$2
bash $I/guest-run.sh mut-noreserve-$c mut-noreserve $I/tree-mut-noreserve-$c.tgz $Z turns many:fwd:BQ many:rev:QB
bash $I/guest-run.sh mut-declorder-$c mut-declorder $I/tree-mut-declorder-$c.tgz $Z turns scarce:fwd:BQ scarce:rev:BQ
bash $I/guest-run.sh mut-nointerrupt-$c mut-nointerrupt $I/tree-mut-nointerrupt-$c.tgz $Z turns stop:fwd:BQ stop:fwd:QB stop:rev:B
