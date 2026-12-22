# Sourced by the runners under test/wire: the one judgement of each driver
# invocation (wire_verdict.py), so that no runner reads a verdict on its own.
#
#   wire_shape=(--outcome ... --checks ... --fields '...' --details '...')
#       Set by the runner after sourcing this: what a passing row of its
#       driver looks like. A row with any field not declared is no pass; a
#       runner that declares nothing takes only a bare `verdict` row.
#   wire_judge ROWS RAWFILE KEY LABEL RC RAW [FIELD=VALUE...]
#       RAW is the file the driver's stdout went to, byte for byte ($(...)
#       would drop trailing newlines and NULs). It is moved to the end of
#       RAWFILE, or left alone if RAWFILE is empty.
#       Appends the judged row to ROWS and prints its summary line. Status 0
#       only for a pass: driver status RC 0, exactly one JSON row for case
#       KEY (or the FIELD=VALUE identity given) in the declared shape, its
#       outcome a pass and its checks, at least one, all ok. A judge that
#       cannot run records an error row.
#   wire_cases DRIVER N
#       Sets `cases` to every case DRIVER --list names, one a line. Status 1
#       if the list failed, names a case twice or a blank one, or is not N
#       long: N is the runner's own count, so that a list cut short is not
#       taken for every case. A new case changes N.
#   wire_rows ROWS N
#       Status 0 only if ROWS holds exactly N rows.
wire_verdict_py="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/wire_verdict.py"

wire_shape=()

wire_judge() {
  local rows=$1 rawfile=$2 key=$3 label=$4 rc=$5 raw=$6 row st=0
  shift 6
  row=$(python3 -IB "$wire_verdict_py" judge "$key" "$label" "$rc" "${wire_shape[@]}" "$@" < "$raw") || st=$?
  if [ -n "$rawfile" ]; then
    cat "$raw" >> "$rawfile"
    [ -z "$(tail -c 1 "$raw")" ] || echo >> "$rawfile"
    rm "$raw"
  fi
  if [ "$st" -gt 1 ] || [ -z "$row" ]; then
    row="{\"case\": \"$key\", \"label\": \"$label\", \"verdict\": \"error\", \"error\": \"the judge exited $st\", \"driver_rc\": $rc}"
    st=1
  fi
  printf '%s\n' "$row" >> "$rows"
  printf '%s\n' "$row" | python3 -IB "$wire_verdict_py" summary || true
  return "$st"
}

wire_cases() {
  local listed
  listed=$(python3 -IB "$1" --list) || { echo "$1 --list failed: which cases there are is unknown" >&2; return 1; }
  mapfile -t cases <<< "$listed"
  if [ "${#cases[@]}" != "$2" ] || grep -qx '[[:space:]]*' <<< "$listed" || [ -n "$(sort <<< "$listed" | uniq -d)" ]; then
    echo "$1 --list names ${#cases[@]} cases, want $2, each once" >&2
    return 1
  fi
}

wire_rows() {
  local n
  n=$(wc -l < "$1")
  [ "$n" -eq "$2" ] || { echo "$1 has $n rows for $2 cases" >&2; return 1; }
}
