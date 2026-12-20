#!/bin/bash
# Retiring or deleting one FSEvents bind root must not evict another mount's
# warm metadata, host edits during the retirement window must still invalidate,
# and remounting a retired root after a host edit must see fresh contents (#1043).
set -eu
D=${D:-docker}
base=$(mktemp -d)
base=$(cd "$base" && pwd -P)
live=
old=
cleanup() {
  if [ -n "$old" ]; then $D rm -f "$old" >/dev/null 2>&1 || true; fi
  if [ -n "$live" ]; then $D rm -f "$live" >/dev/null 2>&1 || true; fi
  rm -rf "$base"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP ALRM

mkdir "$base/live"
python3 - "$base/live" <<'PY'
import os, sys
for i in range(500):
    with open(os.path.join(sys.argv[1], str(i)), "wb") as f:
        f.write(b"hello")
PY
printf 'init' > "$base/live/stream-probe.txt"
live=$($D run -d -v "$base/live:/w" python:3.13-alpine sleep 120)
failed=0
for mode in retained deleted; do
  mkdir "$base/$mode"
  if [ "$mode" = retained ]; then
    printf 'before' > "$base/$mode/check.txt"
  fi
  old=$($D run -d -v "$base/$mode:/other" python:3.13-alpine sleep 120)
  # Subscribe to both roots before warming the one that stays mounted.
  sleep 1.5
  if [ "$mode" = retained ]; then
    [ "$($D exec "$old" cat /other/check.txt)" = before ] || { echo "unexpected initial check.txt"; exit 1; }
  fi
  # Warm all 500 files and record the warm baseline in this same run.
  warm_base=$($D exec "$live" python3 -c '
import os, time
assert sum(os.stat(f"/w/{i}").st_size for i in range(500)) == 2500
t0 = time.monotonic()
assert sum(os.stat(f"/w/{i}").st_size for i in range(500)) == 2500
print(f"{(time.monotonic() - t0) * 1000:.2f}")
')
  $D rm -f "$old" >/dev/null
  old=
  if [ "$mode" = deleted ]; then rmdir "$base/$mode"; fi
  # Cross KEEP_RECENT (3 s) plus a rescan (1 s), well within the 15 s lease,
  # while editing stream-probe.txt across the retirement/stream-swap window.
  for step in 1 2 3 4 5; do
    sleep 0.7
    printf 'probe-%s-%d' "$mode" "$step" > "$base/live/stream-probe.txt"
    sleep 0.3
    got=$($D exec "$live" cat /w/stream-probe.txt)
    if [ "$got" != "probe-$mode-$step" ]; then
      echo "stale read during $mode retirement step $step: got [$got]" >&2
      exit 1
    fi
  done
  $D exec "$live" python3 -c '
import os, sys, time
mode = sys.argv[1]
base_ms = float(sys.argv[2])
start = time.monotonic()
assert sum(os.stat(f"/w/{i}").st_size for i in range(500)) == 2500
ms = (time.monotonic() - start) * 1000
print(f"{mode} unrelated directory: {ms:.2f} ms (warm baseline {base_ms:.2f} ms)")
limit = max(15.0, min(25.0, base_ms * 4.0))
assert ms < limit, f"retiring a bind root evicted warm metadata ({ms:.2f} ms >= {limit:.2f} ms)"
' "$mode" "$warm_base" || failed=1
  # The replacement stream must still invalidate host edits on the live mount.
  printf 'edited-on-mac' > "$base/live/0"
  sleep 0.3
  [ "$($D exec "$live" cat /w/0)" = edited-on-mac ] || { echo "stale read after $mode"; exit 1; }
  printf 'hello' > "$base/live/0"
  # A retired root edited while unwatched must not serve stale data when remounted.
  if [ "$mode" = retained ]; then
    printf 'after-retire' > "$base/$mode/check.txt"
    got=$($D run --rm -v "$base/$mode:/other" python:3.13-alpine cat /other/check.txt)
    [ "$got" = after-retire ] || { echo "stale read on remounted retired root: got [$got]"; exit 1; }
  fi
done
if [ "$failed" -eq 0 ]; then
  echo "PASS bind root retirement keeps unrelated warm cache and stays coherent"
fi
exit "$failed"
