#!/usr/bin/env bash
# Exercise failure propagation at the producer boundary without privileges.
# A failed setup must retain earlier attempts but invalidate their seal.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir bin evidence evidence/6.12.115
printf '#!/bin/bash\nexit 71\n' > bin/sudo
chmod +x bin/sudo
cp "$here/../docs/research/data/2026-12-20-release-gate/live/evidence/6.12.115/udp.exact-recipient.1.log" evidence/6.12.115/
(cd evidence/6.12.115 && sha256sum -- *.log > SHA256SUMS && cp SHA256SUMS ../../original)
# Also intercept the root-only timeout adapter if tests run as root locally.
cp bin/sudo bin/timeout
if PATH="$work/bin:$PATH" bash "$here/wire-lane.sh" "$here/release-evidence.tsv" /bin/false \
    0123456789abcdef0123456789abcdef01234567 6.12.115 evidence 501 1000 > log 2>&1; then
  echo '::error::wire setup failed but producer passed'; exit 1
fi
grep -q 'udp/exact-recipient attempt 2 did not complete' log
(cd evidence/6.12.115 && sha256sum -c ../../original)
if [ -e evidence/6.12.115/SHA256SUMS ]; then
  echo '::error::failed attempt left a usable seal over an earlier success'; exit 1
fi
echo 'ok   failed attempt left previous evidence intact but unsealed'

# A name the producer has no case for runs nothing, rather than another case
# under that name. The gate requires the manifest to name exactly its cases.
if python3 "$here/wire_case.py" /bin/false udp no-such-case 1 0123456789abcdef0123456789abcdef01234567 \
    unknown.log > log 2>&1 || [ "$(cat log)" != 'wire_case.py: no case udp/no-such-case' ] || [ -e unknown.log ]; then
  cat log
  echo '::error::the producer ran a case it does not have'; exit 1
fi
echo 'ok   a case the producer does not have is refused'
