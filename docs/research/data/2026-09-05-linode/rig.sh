#!/bin/bash
set -u

R=/d/Coding/zl4
S=/c/Users/Administrator/AppData/Local/Temp/zl4-issue65-slot-sitting
ENV="$S/rental.env"
KEY="$HOME/.ssh/zl4_bench"
REGION=sg-sin-2
IMAGE=linode/debian13
SOURCE_REV=593000f8401e5f3b81c713359f3f59eaece91644
KEEP_IDS="<protected instance IDs omitted, as in teardown.log>"
SSHOPTS=(-i "$KEY" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -o LogLevel=ERROR)
ssh_to() { local host=$1; shift; ssh "${SSHOPTS[@]}" "root@$host" "$@"; }
scp_to() { scp -q "${SSHOPTS[@]}" "$@"; }
load_env() { [ -f "$ENV" ] || { echo "missing $ENV" >&2; exit 1; }; source "$ENV"; }

cmd=${1:-}; shift || true
case "$cmd" in
preflight)
  [ "$(git -C "$R" rev-parse HEAD)" = "$SOURCE_REV" ] || { echo "wrong source revision" >&2; exit 1; }
  [ -z "$(git -C "$R" status --porcelain)" ] || { echo "worktree is dirty" >&2; exit 1; }
  [ ! -e "$ENV" ] || { echo "rental.env already exists" >&2; exit 1; }
  actual=$(linode-cli linodes list --json | python -c "import json,sys; print(' '.join(str(x['id']) for x in json.load(sys.stdin)))")
  [ "$actual" = "$KEEP_IDS" ] || { echo "unexpected instance list: $actual" >&2; exit 1; }
  nvpc=$(linode-cli vpcs list --json | python -c "import json,sys; print(len(json.load(sys.stdin)))")
  [ "$nvpc" = 0 ] || { echo "VPC list is not empty" >&2; exit 1; }
  for f in "$S/artifacts/zl4-s4" "$S/artifacts/zl4-s8" "$S/artifacts/bench" "$KEY" "$KEY.pub"; do
    [ -e "$f" ] || { echo "missing $f" >&2; exit 1; }
  done
  sha256sum "$S/artifacts/zl4-s4" "$S/artifacts/zl4-s8" "$S/artifacts/bench"
  echo "preflight OK"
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
  echo "created VPC $VPCID, proxy $PROXY_ID, load $LOAD_ID"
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
  ssh_to "$PROXY_PUB" "cd /root/zl4-bench && ln -sf zl4-s4 zl4 && sed -i 's/\r$//' *.sh && chmod +x zl4-s4 zl4-s8 *.sh && export DEBIAN_FRONTEND=noninteractive && apt-get -qq update && apt-get -qq install -y ethtool curl iproute2 nginx libnginx-mod-stream haproxy >/dev/null && systemctl stop nginx haproxy 2>/dev/null; systemctl disable nginx haproxy 2>/dev/null; systemctl mask nginx haproxy 2>/dev/null; pkill -x nginx 2>/dev/null; pkill -x haproxy 2>/dev/null; true"

  ssh_to "$LOAD_PUB" "mkdir -p /root/zl4-bench/conf /root/logs"
  scp_to "$S/artifacts/bench" "$R/bench/lib.sh" "$R/bench/threeway.sh" "$R/bench/threeway-rounds.sh" "root@$LOAD_PUB:/root/zl4-bench/"
  scp_to "$R/bench/conf/zl4-scale.conf" "$R/bench/conf/nginx-threeway.conf" "$R/bench/conf/haproxy-threeway.cfg" "root@$LOAD_PUB:/root/zl4-bench/conf/"
  scp_to "$S/smoke.sh" "$S/sit.sh" "root@$LOAD_PUB:/root/"
  ssh_to "$LOAD_PUB" "cd /root/zl4-bench && sed -i 's/\r$//' *.sh conf/* /root/smoke.sh /root/sit.sh && chmod +x bench *.sh /root/smoke.sh /root/sit.sh && export DEBIAN_FRONTEND=noninteractive && apt-get -qq update && apt-get -qq install -y iproute2 >/dev/null"

  LKEY=$(ssh_to "$LOAD_PUB" "[ -f ~/.ssh/id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519; cat ~/.ssh/id_ed25519.pub")
  ssh_to "$PROXY_PUB" "grep -qF '$LKEY' ~/.ssh/authorized_keys || echo '$LKEY' >> ~/.ssh/authorized_keys"
  ssh_to "$LOAD_PUB" "echo '$PROXY_VPC' > /root/proxy; ssh -o BatchMode=yes -o StrictHostKeyChecking=no root@$PROXY_VPC true"
  echo "deployed proxy=$PROXY_VPC load=$LOAD_VPC"
  ;;
verify)
  load_env
  echo "source $SOURCE_REV"
  echo "local hashes"
  sha256sum "$S/artifacts/zl4-s4" "$S/artifacts/zl4-s8" "$S/artifacts/bench"
  echo "remote hashes"
  ssh_to "$PROXY_PUB" "sha256sum /root/zl4-bench/zl4-s4 /root/zl4-bench/zl4-s8; uname -r; nproc; cat /proc/sys/kernel/random/boot_id"
  ssh_to "$LOAD_PUB" "sha256sum /root/zl4-bench/bench; uname -r; nproc; cat /proc/sys/kernel/random/boot_id"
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
  actual=$(linode-cli linodes list --json | python -c "import json,sys; print(' '.join(str(x['id']) for x in json.load(sys.stdin)))")
  nvpc=$(linode-cli vpcs list --json | python -c "import json,sys; print(len(json.load(sys.stdin)))")
  echo "instances=$actual vpcs=$nvpc"
  [ "$actual" = "$KEEP_IDS" ] && [ "$nvpc" = 0 ]
  ;;
*)
  echo "usage: rig.sh preflight|create|deploy|verify|launch smoke|launch sit|status PHASE|fetch DIR|teardown" >&2
  exit 2
  ;;
esac
