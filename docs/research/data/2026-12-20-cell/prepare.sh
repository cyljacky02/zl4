#!/usr/bin/env bash
# Run at repository root in a checkout with both pinned git objects. Needs patch(1).
set -euo pipefail
bundle=$(cd "$(dirname "$0")" && pwd)
mkdir "${1:?new directory}"
out=$(cd "$1" && pwd)
for x in 77d1c36 91636a3; do
  mkdir "$out/$x"
  git archive "$x" src build.zig build.zig.zon 'bench/*.zig' | tar xf - -C "$out/$x"
done
for x in checked groups budget total compact packed; do
  cp -R "$out/77d1c36" "$out/$x"
  patch -d "$out/$x" -p1 < "$bundle/$x.patch"
done
cp -R "$out/91636a3" "$out/rotating"
patch -d "$out/rotating" -p1 < "$bundle/rotating.patch"
for x in 91636a3 rotating; do
  cp "$bundle"/freshness.{py,sh} "$out/$x/"
done
cp "$bundle"/{ports,packing,nat,inherit,reference,isolation,cost}.py "$bundle"/{ports,replay}.sh "$out/"
python3 -B - "$bundle/build.log" "$out" <<'PY'
import hashlib,sys
from pathlib import Path
for row in Path(sys.argv[1]).read_text().splitlines():
    if row.endswith('.zig'):
        sha, name=row.split()
        if hashlib.sha256((Path(sys.argv[2])/name).read_bytes()).hexdigest()!=sha:
            raise SystemExit('wrong source: '+name)
health = Path(sys.argv[1]).with_name('health.log').read_text().splitlines()
for line in health:
    if line.endswith('health.zig'):
        sha, name = line.split()
        path = Path(sys.argv[2])/name if name.startswith('rotating/') else Path(sys.argv[2])/'91636a3'/name
        assert hashlib.sha256(path.read_bytes()).hexdigest() == sha, path
print('recorded source digests matched')
PY
