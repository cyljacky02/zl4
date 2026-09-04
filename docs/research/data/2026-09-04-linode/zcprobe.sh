#!/bin/bash
# #59 deviation 5: one probe invocation, not a row. bpftrace on the proxy
# counts the kernel's copy sites and io_uring's notification paths during a
# 64 MB zl4zc bulk invocation; the invocation's own ops line sits beside them.
set -u
cd /root/zl4-bench
PROXY=$(cat /root/proxy)
export PROXY BACKENDS=12 LOADGENS=16 REPEATS=1
echo "=== zcprobe start $(date -u +%FT%TZ) boot=$(cat /proc/sys/kernel/random/boot_id)"
echo "--- bpftrace install on proxy ---"
ssh -o BatchMode=yes -o StrictHostKeyChecking=no root@$PROXY 'export DEBIAN_FRONTEND=noninteractive; apt-get -qq update >/dev/null 2>&1; apt-get -qq install -y bpftrace >/dev/null 2>&1; bpftrace --version; ls /sys/kernel/btf/vmlinux'
cat > /tmp/zcprobe.bt <<'BT'
kprobe:skb_copy_ubufs { @skb_copy_ubufs = count(); }
kprobe:skb_zerocopy_clone { @skb_zerocopy_clone = count(); }
kprobe:__pskb_pull_tail { @pskb_pull_tail = count(); }
kprobe:io_tx_ubuf_complete /arg2 == 0/ { @complete_success_false = count(); }
kprobe:io_tx_ubuf_complete /arg2 != 0 && arg0 == 0/ { @complete_flush_null_skb = count(); }
kprobe:io_tx_ubuf_complete /arg2 != 0 && arg0 != 0/ { @complete_skb_success = count(); }
kprobe:io_link_skb {
  $skb = (struct sk_buff *)arg0;
  $shinfo = (struct skb_shared_info *)($skb->head + $skb->end);
  if (($shinfo->flags & 1) != 0) { @io_link_skb_prev_uarg_present = count(); } else { @io_link_skb_first_attach = count(); }
}
kretprobe:io_link_skb /retval == 0/ { @io_link_skb_ret0 = count(); }
kretprobe:io_link_skb /retval != 0/ { @io_link_skb_ret_err[retval] = count(); }
BT
cat > /tmp/zcprobe-simple.bt <<'BT'
kprobe:skb_copy_ubufs { @skb_copy_ubufs = count(); }
kprobe:skb_zerocopy_clone { @skb_zerocopy_clone = count(); }
kprobe:__pskb_pull_tail { @pskb_pull_tail = count(); }
kprobe:io_tx_ubuf_complete /arg2 == 0/ { @complete_success_false = count(); }
kprobe:io_tx_ubuf_complete /arg2 != 0 && arg0 == 0/ { @complete_flush_null_skb = count(); }
kprobe:io_tx_ubuf_complete /arg2 != 0 && arg0 != 0/ { @complete_skb_success = count(); }
kretprobe:io_link_skb /retval == 0/ { @io_link_skb_ret0 = count(); }
kretprobe:io_link_skb /retval != 0/ { @io_link_skb_ret_err[retval] = count(); }
BT
scp -q -o BatchMode=yes -o StrictHostKeyChecking=no /tmp/zcprobe.bt /tmp/zcprobe-simple.bt root@$PROXY:/tmp/
echo "--- dry-run compile of the struct-reading script ---"
if ssh -o BatchMode=yes -o StrictHostKeyChecking=no root@$PROXY 'bpftrace -d /tmp/zcprobe.bt >/dev/null 2>/tmp/zcprobe-compile.err'; then SCRIPT=/tmp/zcprobe.bt; echo "struct-reading script compiles"; else SCRIPT=/tmp/zcprobe-simple.bt; echo "struct-reading script failed to compile; using the simple one:"; ssh -o BatchMode=yes -o StrictHostKeyChecking=no root@$PROXY 'tail -5 /tmp/zcprobe-compile.err'; fi
echo "--- starting bpftrace ($SCRIPT) on proxy ---"
ssh -o BatchMode=yes -o StrictHostKeyChecking=no root@$PROXY "setsid nohup bpftrace $SCRIPT > /tmp/zcprobe.out 2>&1 < /dev/null & echo \$! > /tmp/zcprobe.pid; sleep 3; cat /tmp/zcprobe.pid; head -3 /tmp/zcprobe.out"
echo "--- 64 MB bulk, zl4zc, probe attached ---"
WORKLOAD=bulk CONNS=4 BULK_MB=64 SECS=15 ORDER="zl4zc" bash threeway.sh 8 2>&1 | tee /root/logs/zcprobe-full.log | grep -E '^RESULT|!!|ops|tcp_proxy|zero-copy|rep 1|boot'
echo "--- stopping bpftrace ---"
ssh -o BatchMode=yes -o StrictHostKeyChecking=no root@$PROXY 'kill -INT $(cat /tmp/zcprobe.pid); sleep 3; echo "=== bpftrace counts ==="; cat /tmp/zcprobe.out'
echo "=== zcprobe done $(date -u +%FT%TZ)"
echo ZCPROBE-DONE
