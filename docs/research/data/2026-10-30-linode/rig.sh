#!/bin/bash
# Issue 77 NIC payoff sitting driver, operator side. Adapted from the
# 2026-09-05 driver (docs/research/data/2026-09-05-linode/rig.sh):
#   - a `build` step pins the exact source and records complete build options;
#   - there is no `zl4` symlink: every row names its artifact, and a
#     default-path start must fail;
#   - the preconditions add NUMA and the NIC's numa_node;
#   - the preconditions' boot IDs are handed to smoke.sh and sit.sh.
# The protected keep-list rules are unchanged.
set -u

R=/d/Coding/orca_workspace/zl4
S=/c/Users/Administrator/AppData/Local/Temp/zl4-issue77-payoff-sitting
ENV="$S/rental.env"
KEY="$HOME/.ssh/zl4_bench"
REGION=sg-sin-2
IMAGE=linode/debian13
KEEP_IDS="<protected instance IDs omitted, as in teardown.log>"
OPTS_S4="-Dtarget=x86_64-linux -Drelease=true -Dzc-slot-used-mask=true"
OPTS_S8="$OPTS_S4 -Dexperimental-zc-slots=8"
OPTS_BENCH="-target x86_64-linux -OReleaseFast -fstrip"
SSHOPTS=(-i "$KEY" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -o LogLevel=ERROR)
ssh_to() { local host=$1; shift; ssh "${SSHOPTS[@]}" "root@$host" "$@"; }
scp_to() { scp -q "${SSHOPTS[@]}" "$@"; }
load_env() { [ -f "$ENV" ] || { echo "missing $ENV" >&2; exit 1; }; source "$ENV"; }
instances() { linode-cli linodes list --json | python -c "import json,sys; print(' '.join(str(x['id']) for x in json.load(sys.stdin)))"; }
nvpcs() { linode-cli vpcs list --json | python -c "import json,sys; print(len(json.load(sys.stdin)))"; }

cmd=${1:-}; shift || true
case "$cmd" in
build)
  [ -z "$(git -C "$R" status --porcelain)" ] || { echo "worktree is dirty" >&2; exit 1; }
  git -C "$R" fetch -q origin || exit 1
  REV=$(git -C "$R" rev-parse HEAD)
  [ "$REV" = "$(git -C "$R" rev-parse origin/main)" ] || { echo "HEAD $REV is not origin/main" >&2; exit 1; }
  rm -rf "$S/s4" "$S/s8"; mkdir -p "$S/artifacts" "$S/logs"
  (cd "$R" && zig build $OPTS_S4 --prefix "$S/s4" && zig build $OPTS_S8 --prefix "$S/s8") || exit 1
  (cd "$R/bench" && zig build-exe bench.zig $OPTS_BENCH -femit-bin="$S/artifacts/bench") || exit 1
  cp "$S/s4/bin/zl4" "$S/artifacts/zl4-s4" && cp "$S/s8/bin/zl4" "$S/artifacts/zl4-s8" || exit 1
  for f in smoke.sh sit.sh; do sed "s/@SOURCE_REV@/$REV/" "$S/$f" > "$S/artifacts/$f"; done
  echo "$REV" > "$S/source-rev"
  {
    echo "source $REV"
    echo "zig $(zig version)"
    echo "zl4-s4: zig build $OPTS_S4"
    echo "zl4-s8: zig build $OPTS_S8"
    echo "bench:  (bench/) zig build-exe bench.zig $OPTS_BENCH"
    (cd "$S/artifacts" && sha256sum zl4-s4 zl4-s8 bench)
  } | tee "$S/logs/build.log"
  ;;
preflight)
  [ -s "$S/source-rev" ] || { echo "run build first" >&2; exit 1; }
  REV=$(cat "$S/source-rev")
  [ "$(git -C "$R" rev-parse HEAD)" = "$REV" ] || { echo "wrong source revision" >&2; exit 1; }
  [ -z "$(git -C "$R" status --porcelain)" ] || { echo "worktree is dirty" >&2; exit 1; }
  [ ! -e "$ENV" ] || { echo "rental.env already exists" >&2; exit 1; }
  actual=$(instances)
  [ "$actual" = "$KEEP_IDS" ] || { echo "unexpected instance list: $actual" >&2; exit 1; }
  [ "$(nvpcs)" = 0 ] || { echo "VPC list is not empty" >&2; exit 1; }
  for f in zl4-s4 zl4-s8 bench smoke.sh sit.sh; do [ -s "$S/artifacts/$f" ] || { echo "missing artifact $f" >&2; exit 1; }; done
  for f in "$KEY" "$KEY.pub"; do [ -e "$f" ] || { echo "missing $f" >&2; exit 1; }; done
  if grep -q @SOURCE_REV@ "$S/artifacts/smoke.sh" "$S/artifacts/sit.sh"; then echo "drivers not stamped" >&2; exit 1; fi
  (cd "$S/artifacts" && sha256sum zl4-s4 zl4-s8 bench)
  echo "preflight OK: source $REV, keep-list intact, no VPC"
  ;;
create)
  [ ! -e "$ENV" ] || { echo "rental.env already exists" >&2; exit 1; }
  START_EPOCH=$(date +%s)
  VPCID=$(linode-cli vpcs create --label zl4eph-vpc --region "$REGION" --subnets.label bench --subnets.ipv4 10.7.0.0/24 --json | python -c "import json,sys; print(json.load(sys.stdin)[0]['id'])") || exit 1
  SUBNET=$(linode-cli vpcs subnets-list "$VPCID" --json | python -c "import json,sys; print(json.load(sys.stdin)[0]['id'])") || exit 1
  printf 'START_EPOCH=%s\nVPCID=%s\nSUBNET=%s\n' "$START_EPOCH" "$VPCID" "$SUBNET" > "$ENV"
  PW=$(openssl rand -base64 24)
  PUB=$(cat "$KEY.pub")
  create_one() {
    linode-cli linodes create --label "zl4eph-$1" --region "$REGION" --type "$2" --image "$IMAGE" \
      --root_pass "$PW" --authorized_keys "$PUB" \
      --interfaces "[{\"purpose\":\"public\"},{\"purpose\":\"vpc\",\"subnet_id\":$SUBNET}]" --json \
      | python -c "import json,sys; x=json.load(sys.stdin)[0]; print(x['id'], x['ipv4'][0])"
  }
  read -r PROXY_ID PROXY_PUB < <(create_one proxy g6-dedicated-16)
  [ -n "${PROXY_ID:-}" ] || exit 1
  printf 'PROXY_ID=%s\nPROXY_PUB=%s\n' "$PROXY_ID" "$PROXY_PUB" >> "$ENV"
  read -r LOAD_ID LOAD_PUB < <(create_one load g6-dedicated-32)
  [ -n "${LOAD_ID:-}" ] || exit 1
  printf 'LOAD_ID=%s\nLOAD_PUB=%s\n' "$LOAD_ID" "$LOAD_PUB" >> "$ENV"
  echo "created VPC $VPCID, proxy $PROXY_ID, load $LOAD_ID at $(date -u -d "@$START_EPOCH" +%FT%TZ)"
  ;;
deploy)
  load_env
  for host in "$PROXY_PUB" "$LOAD_PUB"; do
    ok=0
    for i in $(seq 1 60); do
      if ssh_to "$host" true 2>/dev/null; then ok=1; break; fi
      sleep 5
    done
    [ "$ok" = 1 ] || { echo "$host never accepted SSH" >&2; exit 1; }
  done
  PROXY_VPC=$(ssh_to "$PROXY_PUB" "ip -o -4 addr show eth1 | awk '{print \$4}' | cut -d/ -f1")
  LOAD_VPC=$(ssh_to "$LOAD_PUB" "ip -o -4 addr show eth1 | awk '{print \$4}' | cut -d/ -f1")
  [ -n "$PROXY_VPC" ] && [ -n "$LOAD_VPC" ] || { echo "VPC address missing" >&2; exit 1; }
  printf 'PROXY_VPC=%s\nLOAD_VPC=%s\n' "$PROXY_VPC" "$LOAD_VPC" >> "$ENV"

  ssh_to "$PROXY_PUB" "mkdir -p /root/zl4-bench /root/logs"
  scp_to "$S/artifacts/zl4-s4" "$S/artifacts/zl4-s8" "$R/bench/lib.sh" "$R/bench/nic-proxy.sh" "$R/bench/nic-probe.sh" "root@$PROXY_PUB:/root/zl4-bench/"
  ssh_to "$PROXY_PUB" "cd /root/zl4-bench && sed -i 's/\r$//' *.sh && chmod +x zl4-s4 zl4-s8 *.sh && export DEBIAN_FRONTEND=noninteractive && apt-get -qq update && apt-get -qq install -y ethtool curl iproute2 nginx libnginx-mod-stream haproxy >/dev/null && systemctl stop nginx haproxy 2>/dev/null; systemctl disable nginx haproxy 2>/dev/null; systemctl mask nginx haproxy 2>/dev/null; pkill -x nginx 2>/dev/null; pkill -x haproxy 2>/dev/null; true"

  ssh_to "$LOAD_PUB" "mkdir -p /root/zl4-bench/conf /root/logs"
  scp_to "$S/artifacts/bench" "$R/bench/lib.sh" "$R/bench/threeway.sh" "$R/bench/threeway-rounds.sh" "root@$LOAD_PUB:/root/zl4-bench/"
  scp_to "$R/bench/conf/zl4-scale.conf" "$R/bench/conf/nginx-threeway.conf" "$R/bench/conf/haproxy-threeway.cfg" "root@$LOAD_PUB:/root/zl4-bench/conf/"
  scp_to "$S/artifacts/smoke.sh" "$S/artifacts/sit.sh" "root@$LOAD_PUB:/root/"
  ssh_to "$LOAD_PUB" "cd /root/zl4-bench && sed -i 's/\r$//' *.sh conf/* /root/smoke.sh /root/sit.sh && chmod +x bench *.sh /root/smoke.sh /root/sit.sh && export DEBIAN_FRONTEND=noninteractive && apt-get -qq update && apt-get -qq install -y iproute2 >/dev/null"

  LKEY=$(ssh_to "$LOAD_PUB" "[ -f ~/.ssh/id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519; cat ~/.ssh/id_ed25519.pub")
  ssh_to "$PROXY_PUB" "grep -qF '$LKEY' ~/.ssh/authorized_keys || echo '$LKEY' >> ~/.ssh/authorized_keys"
  ssh_to "$LOAD_PUB" "echo '$PROXY_VPC' > /root/proxy; ssh -o BatchMode=yes -o StrictHostKeyChecking=no root@$PROXY_VPC true"
  echo "deployed proxy=$PROXY_VPC load=$LOAD_VPC"
  ;;
verify)
  # The preconditions record (contract section 4 step 1), and the boot IDs
  # every later run is checked against, handed to smoke.sh and sit.sh.
  load_env
  REV=$(cat "$S/source-rev")
  echo "source $REV"
  sed -n '2,5p' "$S/logs/build.log"
  echo "local hashes"
  (cd "$S/artifacts" && sha256sum zl4-s4 zl4-s8 bench)
  echo "remote hashes"
  ssh_to "$PROXY_PUB" "sha256sum /root/zl4-bench/zl4-s4 /root/zl4-bench/zl4-s8; test ! -e /root/zl4-bench/zl4 && echo 'no default zl4 binary'"
  ssh_to "$LOAD_PUB" "sha256sum /root/zl4-bench/bench"
  for role in proxy load; do
    if [ "$role" = proxy ]; then host=$PROXY_PUB; else host=$LOAD_PUB; fi
    echo "--- $role"
    ssh_to "$host" 'uname -r; nproc; cat /proc/sys/kernel/random/boot_id; lscpu | grep -E "^NUMA node"; d=$(readlink -f /sys/class/net/eth1/device); while [ -n "$d" ] && [ ! -e "$d/numa_node" ]; do d=${d%/*}; done; if [ -n "$d" ]; then echo "nic_numa_node=$(cat "$d/numa_node") (${d#/sys/devices/})"; else echo nic_numa_node=unavailable; fi'
  done
  BL=$(ssh_to "$LOAD_PUB" "cat /proc/sys/kernel/random/boot_id")
  BP=$(ssh_to "$PROXY_PUB" "cat /proc/sys/kernel/random/boot_id")
  ssh_to "$LOAD_PUB" "echo '$BL' > /root/boot-load; echo '$BP' > /root/boot-proxy"
  echo "expected boot ids: load=$BL proxy=$BP"
  IFACE=$(ssh_to "$PROXY_PUB" "bash /root/zl4-bench/nic-proxy.sh iface $PROXY_VPC")
  ssh_to "$PROXY_PUB" "bash /root/zl4-bench/nic-proxy.sh info $IFACE" | grep -E '^kernel|^cores|^iface|scatter-gather|cmdline|memlock'
  ssh_to "$LOAD_PUB" "ping -c2 -W2 $PROXY_VPC >/dev/null && echo vpc-reachable; ssh -o BatchMode=yes -o StrictHostKeyChecking=no root@$PROXY_VPC true && echo load-to-proxy-ssh"
  ;;
launch)
  load_env
  phase=${1:?smoke or sit}
  case "$phase" in smoke|sit) ;; *) exit 2 ;; esac
  ssh_to "$LOAD_PUB" "test ! -e /root/${phase}.pid || ! kill -0 \$(cat /root/${phase}.pid) 2>/dev/null; nohup bash /root/${phase}.sh > /root/logs/${phase}.out 2>&1 < /dev/null & echo \$! > /root/${phase}.pid; cat /root/${phase}.pid"
  ;;
status)
  load_env
  phase=${1:?smoke or sit}
  ssh_to "$LOAD_PUB" "echo pid=\$(cat /root/${phase}.pid 2>/dev/null); if kill -0 \$(cat /root/${phase}.pid 2>/dev/null) 2>/dev/null; then echo RUNNING; else echo COMPLETE; fi; tail -40 /root/logs/${phase}.out 2>/dev/null"
  ;;
fetch)
  load_env
  D=${1:?destination}
  mkdir -p "$D"
  scp_to "root@$LOAD_PUB:/root/logs/*" "$D/"
  scp_to "root@$LOAD_PUB:/root/smoke.sh" "root@$LOAD_PUB:/root/sit.sh" "$D/"
  ssh_to "$PROXY_PUB" "mkdir -p /tmp/log-archive /tmp/ss-archive; cd /tmp && tar czf /root/proxy-tmp.tgz threeway-* nic-tw.log log-archive ss-archive"
  scp_to "root@$PROXY_PUB:/root/proxy-tmp.tgz" "$D/"
  cp "$S/logs/build.log" "$D/"
  ls -la "$D"
  ;;
teardown)
  load_env
  for var in PROXY_ID LOAD_ID; do
    eval "id=\${$var:-}"
    [ -n "$id" ] || continue
    case " $KEEP_IDS " in *" $id "*) echo "refusing protected ID $id" >&2; exit 1 ;; esac
    linode-cli linodes delete "$id"
  done
  [ -n "${VPCID:-}" ] && linode-cli vpcs delete "$VPCID"
  rm -f "$ENV"
  actual=$(instances)
  nvpc=$(nvpcs)
  echo "instances=$actual vpcs=$nvpc"
  [ "$actual" = "$KEEP_IDS" ] && [ "$nvpc" = 0 ]
  ;;
*)
  echo "usage: rig.sh build|preflight|create|deploy|verify|launch smoke|launch sit|status PHASE|fetch DIR|teardown" >&2
  exit 2
  ;;
esac
