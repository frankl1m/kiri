#!/bin/bash
# A folder renamed, deleted or replaced on the Mac must leave a running
# container's view at once, not after Apple's one-second cache timeout
# (#1044), with and without an inotify watcher. Each folder is looked up
# for the first time just before the change, so its cached name is fresh:
# only the change's event can make the container look again in time.
#   DOCKER_CONTEXT=kiri tests/bind-dir-rename.sh
set -eu

D=${D:-docker}
bind=$(mktemp -d)
bind=$(cd "$bind" && pwd -P)
container="kiri-bind-dir-rename-$$"
cleanup() {
  $D rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$bind"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP ALRM
failed=0
fail() {
  echo "FAIL $*" >&2
  failed=1
}

for watched in no yes; do
  if [ "$watched" = yes ]; then
    $D run -d --name "$container" -v "$bind:/w" alpine inotifyd - /w:ncwd >/dev/null
  else
    $D run -d --name "$container" -v "$bind:/w" alpine sleep 60 >/dev/null
  fi
  # The daemon scans for new bind sources once a second. Let FSEvents
  # subscribe before testing changes, so this tests the guest's cache.
  sleep 2
  for i in 1 2 3 4; do
    d="$watched-$i"
    mkdir -p "$bind/$d/a/sub" "$bind/$d/r/sub" "$bind/$d/x/sub"
    echo f > "$bind/$d/a/f"; echo g > "$bind/$d/a/sub/g"
    echo old > "$bind/$d/r/f"; echo old > "$bind/$d/x/sub/g"
    # Let the creations' events pass first.
    sleep 0.2
    $D exec "$container" cat "/w/$d/a/f" "/w/$d/a/sub/g" "/w/$d/r/f" "/w/$d/x/sub/g" >/dev/null
    mv "$bind/$d/a" "$bind/$d/b"
    rm -rf "$bind/$d/r"; mkdir "$bind/$d/r"; echo new > "$bind/$d/r/n"
    rm -rf "$bind/$d/x"
    # FSEvents batches changes for 50 ms: allow delivery, but stay well
    # inside the cache timeout.
    sleep 0.25
    # Only old names first: looking up the new name first could move the
    # cached folder there and hide a stale old name.
    out=$($D exec "$container" sh -c '
      cd "/w/$1"
      for p in a a/f a/sub/g r/f x x/sub/g; do [ -e "$p" ] && printf "stale:%s " "$p"; done
      printf "b=%s r=%s" "$(cat b/f b/sub/g 2>&1 | tr "\n" ,)" "$(ls r 2>&1 | tr "\n" ,)"' sh "$d" 2>&1) || true
    [ "$out" = "b=f,g, r=n," ] || fail "watcher: $watched, round $i: $out"
  done
  $D rm -f "$container" >/dev/null
done
if [ "$failed" = 0 ]; then
  echo "PASS renamed, replaced and deleted folders left the container's view, with and without a watcher (8 rounds)"
fi
exit "$failed"
