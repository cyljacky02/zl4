# tail-lib.sh — the proxy lifecycle shared by tail.sh and burst.sh, and
# the per-rep rotation of the variant list that their ORDER=rep runs.
#
# The two rigs run the same confs against the same comparator and must
# start, probe and stop them the same way, or their numbers are not
# comparable; and both interleave their variants per rep the same way
# (ADR-0010's rule for an A/B on a shared runner). Everything here reads
# the rig's globals: ZL4 BENCH STATS PORT BACKS SIZE LOGS PIN_PROXY
# PIN_BE, and sets PROXY and SRV_PIDS. The rig owns its own cleanup trap
# (each has one more thing to kill), its own measurement and its own
# loops.
#
# Variants start_proxy knows, each a conf derived from the two files in
# conf/ and written to $LOGS:
#   zl4-2048      conf/zl4-tail.conf as written (buffers 2048, affinity on,
#                 tick 250ms, connect_timeout 2s, presize_fds on)
#   zl4-8192      + `buffers 8192`       (tail.sh's H2 arena A/B)
#   zl4-nopin     + `affinity off`       (burst.sh's T1)
#   zl4-tick25    + `tick 25ms`          (burst.sh's T2)
#   zl4-tick2500  + `tick 2500ms`        (burst.sh's T2)
#   zl4-noct      connect_timeout 0      (burst.sh's T4: no linked timeout)
#   zl4-nopre     + `presize_fds off`    (the fd-table A/B, ADR-0022)
#   haproxy       conf/haproxy-tail.cfg, nbthread 1
#   haproxy-nopin the same without its cpu-map
# The parser assigns top-level directives in order, so an appended line
# wins over the file's own (the mechanism bundle.sh uses for recv_bundle).

fail() { echo "RIG-BROKEN: $*"; exit 1; }

scrape() { curl -sf "$STATS" 2>/dev/null; }
metric() { scrape | awk -v k="zl4_$1" '$1==k {print $2}'; }

# A phase that cannot scrape has nothing to difference: RIG-BROKEN, never
# a silent zero or a negative delta (bundle.sh's rule).
require_stats() {
    scrape > /dev/null || fail "stats endpoint unreachable ($1)"
}

# The proxy must be alive at both ends of a rep, or its /proc CPU read
# comes back empty and biases the cpu FINDING.
require_proxy() {
    kill -0 "$PROXY" 2>/dev/null || fail "proxy died mid-rep ($1)"
}

check_invariants() {
    local m sg sf bd
    m=$(scrape) || true
    [ -n "$m" ] || fail "stats endpoint unreachable (check_invariants)"
    sg=$(echo "$m" | awk '$1=="zl4_stale_gen" {print $2}')
    sf=$(echo "$m" | awk '$1=="zl4_stale_free" {print $2}')
    bd=$(echo "$m" | awk '$1=="zl4_bundle_desync" {print $2}')
    [ "${sg:-1}" -eq 0 ] && [ "${sf:-1}" -eq 0 ] || fail "stale completions fired (gen=$sg free=$sf) — capture $LOGS and report"
    [ "${bd:-1}" -eq 0 ] || fail "bundle_desync=$bd — capture $LOGS and report"
}

check_bufs_home() {
    # 2 s settle: c1024 tears down ~2k sockets after the generator exits,
    # and the gauge updates once per worker loop.
    local tag=$1 held
    sleep 2
    held=$(metric bufs_held)
    [ "${held:-0}" -eq 0 ] || fail "bufs_held=$held after $tag: buffers leaked out of the ring"
}

start_proxy() { # variant tag
    local variant=$1 tag=$2
    case "$variant" in
        zl4-2048|zl4-8192|zl4-nopin|zl4-tick25|zl4-tick2500|zl4-noct|zl4-nopre)
            cp conf/zl4-tail.conf "$LOGS/$variant.conf"
            case "$variant" in
                zl4-8192)     echo "buffers 8192" >> "$LOGS/$variant.conf" ;;
                zl4-nopin)    echo "affinity off" >> "$LOGS/$variant.conf" ;;
                zl4-tick25)   echo "tick 25ms" >> "$LOGS/$variant.conf" ;;
                zl4-tick2500) echo "tick 2500ms" >> "$LOGS/$variant.conf" ;;
                zl4-nopre)    echo "presize_fds off" >> "$LOGS/$variant.conf" ;;
                zl4-noct)     sed -i 's/connect_timeout 2s/connect_timeout 0/' "$LOGS/$variant.conf"
                              grep -q 'connect_timeout 0' "$LOGS/$variant.conf" || fail "zl4-noct: conf rewrite missed" ;;
            esac
            $PIN_PROXY $ZL4 -c "$LOGS/$variant.conf" > "$LOGS/proxy-$tag.log" 2>&1 &
            PROXY=$!
            local i
            for i in $(seq 1 50); do
                scrape > /dev/null && break
                kill -0 $PROXY 2>/dev/null || { cat "$LOGS/proxy-$tag.log"; fail "zl4 exited at startup ($tag)"; }
                sleep 0.2
            done
            scrape > /dev/null || fail "stats endpoint never came up ($tag)"
            ;;
        haproxy|haproxy-nopin)
            local cfg=conf/haproxy-tail.cfg
            if [ "$variant" = haproxy-nopin ]; then
                cfg="$LOGS/haproxy-nopin.cfg"
                grep -v '^ *cpu-map' conf/haproxy-tail.cfg > "$cfg"
            fi
            $PIN_PROXY haproxy -f "$cfg" -db > "$LOGS/proxy-$tag.log" 2>&1 &
            PROXY=$!
            # Bounded poll on the listen port, like the backend loop — a
            # slow bind must not be reported as a failed smoke test.
            local i up=
            for i in $(seq 1 25); do
                (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && { up=1; break; }
                kill -0 $PROXY 2>/dev/null || { cat "$LOGS/proxy-$tag.log"; fail "haproxy exited at startup ($tag)"; }
                sleep 0.2
            done
            [ -n "$up" ] || { cat "$LOGS/proxy-$tag.log"; fail "haproxy never came up on :$PORT ($tag)"; }
            ;;
        *)
            fail "unknown variant $variant"
            ;;
    esac
    # A proxy that is up but not relaying would spend the rep producing a
    # plausible zero; one end-to-end exchange before the clock starts. It
    # leaves the proxy warm by one connection, the same for every variant.
    timeout 10 $BENCH rr $PORT 1 $SIZE 1 > /dev/null 2>&1 || { cat "$LOGS/proxy-$tag.log"; fail "smoke test failed ($tag)"; }
}

stop_proxy() {
    local tag=$1 i
    [ -n "$PROXY" ] || return 0
    kill "$PROXY" 2>/dev/null
    for i in $(seq 1 20); do
        kill -0 "$PROXY" 2>/dev/null || { wait "$PROXY" 2>/dev/null; PROXY=; return 0; }
        sleep 0.5
    done
    echo "FINDING drain($tag): proxy did not exit within 10 s of SIGTERM; killing it"
    kill -9 "$PROXY" 2>/dev/null
    wait "$PROXY" 2>/dev/null
    PROXY=
}

# The echo backends, up for the whole rig, one per port in BACKS, pinned
# per PIN_BE. Appends to SRV_PIDS.
start_backends() {
    local bi=0 p i UP
    for p in $BACKS; do
        ${PIN_BE[$bi]} $BENCH server $p > "$LOGS/server-$p.log" 2>&1 &
        SRV_PIDS+=($!)
        bi=$((bi + 1))
    done
    for p in $BACKS; do
        UP=
        for i in $(seq 1 25); do
            (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && { UP=1; break; }
            sleep 0.2
        done
        [ -n "$UP" ] || { cat "$LOGS/server-$p.log"; fail "echo backend never came up on :$p"; }
    done
}

# The word list moved left by n places (n taken modulo its length): the
# rotation ORDER=rep applies to the variant list once per rep, so that
# every variant leads in turn (with two variants, they swap on even reps).
rotate_words() { # n word...
    local n=$1 i; shift
    local -a w=("$@")
    [ "${#w[@]}" -gt 0 ] || return 0
    for ((i = 0; i < ${#w[@]}; i++)); do printf '%s ' "${w[$(( (i + n) % ${#w[@]} ))]}"; done
}
