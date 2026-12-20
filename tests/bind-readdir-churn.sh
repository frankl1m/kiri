#!/bin/bash
# A listing of a bind-mounted Mac directory returns every entry that stays put,
# exactly once, while other entries in the same directory change (#1152):
# churn from inside the container, churn from the Mac, and a create in the
# middle of a listing. Prints "ok" when all three hold, else what failed.
#   DOCKER_CONTEXT=kiri tests/bind-readdir-churn.sh
set -u

D=${D:-docker}
IMG=${IMG:-python:3.13-alpine}
here=$(cd "$(dirname "$0")" && pwd)
bind=$(mktemp -d)
bind=$(cd "$bind" && pwd -P)
follow="kiri-readdir-follow-$$"
cleanup() {
  kill ${w1:-} ${w2:-} ${f1:-} 2>/dev/null || true
  $D rm -f "$follow" >/dev/null 2>&1 || true
  rm -rf "$bind"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP ALRM

N=${N:-3000}
SECS=${SECS:-6}
test_py="$here/bind-readdir-churn.py"
run() { $D run --rm -v "$bind:/w" -v "$test_py:/t.py:ro" "$IMG" python3 /t.py "$@"; }

# The stable files are made on the Mac: 3,000 creates over virtiofs take a while.
python3 -I "$test_py" fill "$bind/d" "$N" || exit 1

fail=0
out=$(run mid /w/d "$N" 2>&1) || { echo "mid-listing change: $out"; fail=1; }
out=$(run two /w/d "$N" 2>&1) || { echo "two listings at once: $out"; fail=1; }
out=$(run fresh /w/d 2>&1) || { echo "a change here, then a listing: $out"; fail=1; }
out=$(run guest /w/d "$N" "$SECS" 3 2>&1) || { echo "churn in the container: $out"; fail=1; }

# Churn on the Mac while the container lists.
python3 -I "$test_py" writer "$bind/d" "$((SECS + 3))" > "$bind/w1.out" &
w1=$!
python3 -I "$test_py" writer "$bind/d" "$((SECS + 3))" > "$bind/w2.out" &
w2=$!
out=$(run list /w/d "$N" "$SECS" 2>&1) || { echo "churn on the Mac: $out"; fail=1; }
wait "$w1" "$w2" 2>/dev/null
# A writer that made no round was no churn at all: the listings above would pass for nothing.
for w in w1 w2; do
  grep -qE '^writer rounds: [1-9]' "$bind/$w.out" || { echo "churn on the Mac: a writer on the Mac made no round"; fail=1; }
done

# A change on the Mac shows in the container's next listing, and so does its removal.
mkdir "$bind/f" "$bind/o" || exit 1
python3 -I "$test_py" fill "$bind/f" 300 || exit 1
$D run --rm --name "$follow" -v "$bind:/w" -v "$test_py:/t.py:ro" "$IMG" python3 /t.py follow /w/f /w/o 15 > "$bind/follow.out" 2>&1 &
f1=$!
out=$(python3 -I "$test_py" driver "$bind/f" "$bind/o" 15 2>&1) || { echo "a change on the Mac, then a listing: $out"; fail=1; }
wait "$f1" || { echo "a change on the Mac, then a listing: $(cat "$bind/follow.out")"; fail=1; }
[ "${VERBOSE:-}" ] && echo "$out"

[ "$fail" = 0 ] && echo ok
exit "$fail"
