#!/bin/bash
# Runs as root in the guest. Installs the pinned kernel and the distribution
# packages the laboratory needs. Reboot afterwards (vm/up.sh does).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
KV=6.18.68-061868-generic
KD=6.18.68-061868.202612141042
BASE=https://kernel.ubuntu.com/mainline/v6.18.68/arm64
declare -A SUM=(
  [linux-image-unsigned-${KV}_${KD}_arm64.deb]=a4c13e82724ac3c69551937e2c3db22133d5b5d6af30537f314a6282e908474a
  [linux-modules-${KV}_${KD}_arm64.deb]=e2e376c915846b42d7663392e670265ed090afab69c3d075e9a8e09e83ae8d7f
)
# Background package work would otherwise run during measurements.
systemctl disable --now unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer \
  man-db.timer dpkg-db-backup.timer fwupd-refresh.timer motd-news.timer 2>/dev/null || true
systemctl mask apt-daily.service apt-daily-upgrade.service 2>/dev/null || true

if ! dpkg -s "linux-image-unsigned-$KV" >/dev/null 2>&1; then
  tmp=$(mktemp -d); cd "$tmp"
  for f in "${!SUM[@]}"; do
    curl -fsSLO "$BASE/$f"
    echo "${SUM[$f]}  $f" | sha256sum -c -
  done
  dpkg -i ./*.deb
  cd /; rm -rf "$tmp"
fi

apt-get update -q
apt-get install -y -q --no-install-recommends \
  build-essential pkg-config cmake python3 strace jq xz-utils zstd \
  iproute2 ethtool ca-certificates curl linux-perf libcap2-bin \
  || apt-get install -y -q --no-install-recommends \
  build-essential pkg-config cmake python3 strace jq xz-utils zstd \
  iproute2 ethtool ca-certificates curl linux-tools-common linux-tools-generic libcap2-bin

# Boot the pinned kernel by name, not by sort order.
sed -i 's/^GRUB_DEFAULT=.*/GRUB_DEFAULT=saved/' /etc/default/grub
grep -q '^GRUB_DEFAULT=saved' /etc/default/grub || echo 'GRUB_DEFAULT=saved' >> /etc/default/grub
update-grub
sub=$(grep -o "gnulinux-advanced-[^']*" /boot/grub/grub.cfg | head -1)
ent=$(grep -o "gnulinux-$KV-advanced-[^']*" /boot/grub/grub.cfg | head -1)
[ -n "$ent" ] || { echo "no grub entry for $KV" >&2; exit 1; }
grub-set-default "$sub>$ent"
apt-get clean
dpkg-query -W -f '${Package} ${Version}\n' > /root/packages.txt
echo "provisioned; reboot into $KV"
