#!/bin/bash
# Runs as root in the guest. Installs the pinned kernel and the distribution
# packages the laboratory needs. Reboot afterwards (vm/up.sh does).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
KV=7.3.11+deb14-arm64
# Debian's own build of it, from sid, and nothing else from there (ADR-0027).
# sid moves on: keep the files. DEBS names a directory that has them.
BASE=https://deb.debian.org/debian DEBS=${DEBS:-/tmp/zl4-debs}
declare -A SUM=(
  [pool/main/l/linux-signed-arm64/linux-binary-7.3.11+deb14-arm64_7.3.11-1_arm64.deb]=e7aecec848c9c28cf1154f0bc67fcc40bdf6dfaf960af26f00880415e579461c
  [pool/main/l/linux-signed-arm64/linux-image-7.3.11+deb14-arm64_7.3.11-1_arm64.deb]=60e2dce57f574baa11dbc88f4aa0a7126223ca09429fc9470927b065f106a324
  [pool/main/l/linux/linux-base-7.3.11+deb14-arm64_7.3.11-1_arm64.deb]=7347e7c6ac73bd5e0d818fde9a9e1e0fe785084cf2281fdde94a1eaab8b6710f
  [pool/main/l/linux/linux-modules-7.3.11+deb14-arm64_7.3.11-1_arm64.deb]=f8ce0ec42eb37672e275a129188de709452c38597210b3777d5a44039f6837e4
)
# Background package work would otherwise run during measurements.
systemctl disable --now unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer \
  man-db.timer dpkg-db-backup.timer fwupd-refresh.timer motd-news.timer 2>/dev/null || true
systemctl mask apt-daily.service apt-daily-upgrade.service 2>/dev/null || true

apt-get update -q
apt-get install -y -q --no-install-recommends \
  build-essential pkg-config cmake python3 strace jq xz-utils zstd \
  iproute2 ethtool ca-certificates curl libcap2-bin gcc make

# The kernel needs the linux-base of trixie-backports.
echo 'deb http://deb.debian.org/debian trixie-backports main' > /etc/apt/sources.list.d/zl4-backports.list
apt-get update -q
apt-get install -y -q --no-install-recommends -t trixie-backports linux-base
if [ ! -e "/boot/vmlinuz-$KV" ]; then
  mkdir -p "$DEBS"; cd "$DEBS"
  for f in "${!SUM[@]}"; do
    [ -e "${f##*/}" ] || curl -fsSLO "$BASE/$f"
    echo "${SUM[$f]}  ${f##*/}" | sha256sum -c -
  done
  apt-get install -y -q --no-install-recommends initramfs-tools ./linux-*-"$KV"_*.deb
  cd /; rm -rf "$DEBS"
fi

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
