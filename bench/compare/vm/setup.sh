#!/bin/bash
# In the comparison guest, as an ordinary user with sudo: takes this directory's copy and the frozen binary, builds NGINX and
# the load programs.
#   setup.sh ZL4_BINARY COMMIT MAIN_BINARY CELL_BINARY
set -euo pipefail
zl4=$(realpath "$1") commit=$2 main=$(realpath "$3") cell=$(realpath "$4") here=$(cd "$(dirname "$0")/.." && pwd) R=/opt/zl4-193 V=1.31.11
sudo mkdir -p $R/bin $R/src $R/out; sudo chown -R "$(id -u)" $R
sudo rm -rf $R/repo; mkdir $R/repo; cp -r "$here"/{harness,plan.json} $R/repo/
"$zl4" -V | grep -q "($commit)" || { echo "that binary is not of $commit" >&2; exit 1; }
"$main" -V | grep -q '(dba2290b1e24' || { echo "$main is not main, dba2290b" >&2; exit 1; }
"$cell" -V | grep -q '(f2a351e7a666' || { echo "$cell is not the cell version, f2a351e7" >&2; exit 1; }
install -m 755 "$zl4" $R/bin/zl4; install -m 755 "$main" $R/bin/zl4-main; install -m 755 "$cell" $R/bin/zl4-cell
if [ ! -x $R/bin/nginx ]; then
  curl -fsSL --retry 3 -o $R/src/nginx.tar.gz https://github.com/nginx/nginx/releases/download/release-$V/nginx-$V.tar.gz
  echo "70a9423c0adb82c6092ce2aed7b724c0fb5a50ca15749b1be36f5d76eb19915e  $R/src/nginx.tar.gz" | sha256sum -c -
  rm -rf $R/src/nginx; mkdir $R/src/nginx; tar -xzf $R/src/nginx.tar.gz -C $R/src/nginx --strip-components=1
  # -O2, as distributions build it (its own default is -O). Without HTTP: only the stream proxy is under test.
  (cd $R/src/nginx && ./configure --prefix=/tmp/nginx-prefix --with-stream --without-http --without-pcre --with-cc-opt='-O2 -g' > configure.log && make -j2 > make.log 2>&1)
  install -m 755 $R/src/nginx/objs/nginx $R/bin/nginx
fi
for f in gen sink; do gcc -O2 -g -Wall -Wextra -Werror -o $R/bin/lab-$f $R/repo/harness/$f.c -lpthread -lm; done
$R/bin/lab-gen selftest | grep -c '^ok'
python3 - > $R/bin/identities.json <<'P'
import hashlib, json, subprocess
out = {}
for n, args in (("zl4", ["-V"]), ("zl4-main", ["-V"]), ("zl4-cell", ["-V"]), ("nginx", ["-V"]), ("lab-gen", None), ("lab-sink", None)):
    p = f"/opt/zl4-193/bin/{n}"
    out[n] = {"sha256": hashlib.sha256(open(p, "rb").read()).hexdigest()}
    if args:
        c = subprocess.run([p, *args], capture_output=True, text=True)
        out[n]["version"] = (c.stdout + c.stderr).strip().splitlines()
print(json.dumps(out, indent=1))
P
cat $R/bin/identities.json
