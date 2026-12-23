set -u
D=/home/bread.guest/z167-lab/ckpt186-119bc9d-$(date +%s)-$$
mkdir -p "$D" && cd "$D" && tar -xzf /home/bread.guest/z167-lab/ckpt/gate186-119bc9d.tgz && cp /home/bread.guest/z167-lab/ckpt/candidate186.sh candidate.sh
echo "dir=$D"
for stage in build gate blocked options; do
  flock -x -w 1200 /tmp/zl4-167-timing.lock bash candidate.sh 119bc9d "$stage" > "$stage.log" 2>&1; echo "$stage exit=$?"
done
gzip -cn rows.jsonl > rows.jsonl.gz
echo "done $(date)"
