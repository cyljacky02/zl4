# Sourced by the runners under test/wire: the one judgement of each driver
# invocation (wire_verdict.py), so that no runner reads a verdict on its own.
#
#   wire_judge ROWS RAWFILE KEY LABEL RC RAW [FIELD=VALUE...]
#       Appends the driver's stdout RAW to RAWFILE (none if RAWFILE is empty),
#       appends the judged row to ROWS and prints its summary line. Status 0
#       only for a pass: driver status RC 0, exactly one JSON row for case
#       KEY (or the FIELD=VALUE identity given), explicit non-empty checks
#       all ok, nothing contradicting it. A judge that cannot run records an
#       error row.
#   wire_rows ROWS N
#       Status 0 only if ROWS holds exactly N rows.
wire_verdict_py="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/wire_verdict.py"

wire_judge() {
  local rows=$1 rawfile=$2 key=$3 label=$4 rc=$5 raw=$6 row st=0
  shift 6
  [ -z "$rawfile" ] || printf '%s\n' "$raw" >> "$rawfile"
  row=$(printf '%s' "$raw" | python3 -IB "$wire_verdict_py" judge "$key" "$label" "$rc" "$@") || st=$?
  if [ "$st" -gt 1 ] || [ -z "$row" ]; then
    row="{\"case\": \"$key\", \"label\": \"$label\", \"verdict\": \"error\", \"error\": \"the judge exited $st\", \"driver_rc\": $rc}"
    st=1
  fi
  printf '%s\n' "$row" >> "$rows"
  printf '%s\n' "$row" | python3 -IB "$wire_verdict_py" summary || true
  return "$st"
}

wire_rows() {
  local n
  n=$(wc -l < "$1")
  [ "$n" -eq "$2" ] || { echo "$1 has $n rows for $2 cases" >&2; return 1; }
}
