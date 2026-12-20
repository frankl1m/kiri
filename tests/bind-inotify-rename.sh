#!/bin/bash
# A single-file inotify watch on a macOS bind mount must receive IN_ATTRIB and
# IN_DELETE_SELF when the file is replaced on the Mac by a rename (editor
# "safe write": write temp file, rename over target), so file watchers such as
# ts-node-dev, webpack and chokidar know to re-watch the path instead of going
# silent forever (#1073).
#   DOCKER_CONTEXT=kiri tests/bind-inotify-rename.sh
set -eu

D=${D:-docker}
bind=$(mktemp -d)
bind=$(cd "$bind" && pwd -P)
container="kiri-bind-inotify-rename-$$"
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

# Scenario 1: in-place write, then editor safe-write rename, then re-watch and
# verify subsequent in-place write and second safe-write both deliver events.
# BusyBox inotifyd event letters: c=MODIFY, w=CLOSE_WRITE, e=ATTRIB, D=DELETE_SELF.
echo "v0" > "$bind/app.ts"
echo "same" > "$bind/same.ts"
echo "pre0" > "$bind/pre.ts"

$D run -d --name "$container" -v "$bind:/w" alpine sh -c '
  # Watch /w/app.ts; record every event, and re-attach when DELETE_SELF fires
  # (the pattern dev servers like ts-node-dev and chokidar use).
  (
    round=0
    mkfifo /tmp/app.fifo
    while [ "$round" -lt 4 ]; do
      round=$((round + 1))
      inotifyd - "/w/app.ts:cweD" > /tmp/app.fifo &
      ipid=$!
      while IFS= read -r line; do
        printf "r%d:%s:%s\n" "$round" "$line" "$(cat /w/app.ts 2>/dev/null || echo missing)" >> /tmp/app.log
        case "$line" in
          *D*) kill "$ipid" 2>/dev/null; break ;;
        esac
      done < /tmp/app.fifo
      wait "$ipid" 2>/dev/null || true
    done
  ) &
  inotifyd - "/w/same.ts:cweD" | while IFS= read -r line; do echo "$line" >> /tmp/same.log; done &
  inotifyd - "/w/pre.ts:cweD" | while IFS= read -r line; do echo "$line" >> /tmp/pre.log; done &
  sleep 60
' >/dev/null

# Wait for FSEvents to subscribe to the new bind source.
sleep 2

# 1. In-place write: must emit MODIFY/CLOSE_WRITE and must NOT emit DELETE_SELF.
echo "v1" > "$bind/app.ts"
sleep 0.5
app_log=$($D exec "$container" cat /tmp/app.log 2>/dev/null || true)
echo "$app_log" | grep -q "r1:.*c.*/w/app.ts:v1" || fail "in-place write missed MODIFY: $app_log"
echo "$app_log" | grep -q "r1:.*D" && fail "in-place write falsely emitted DELETE_SELF: $app_log"

# 2. Editor safe-write (write temp + rename over target): must emit ATTRIB + DELETE_SELF.
echo "v2" > "$bind/.app.ts.tmp"
mv "$bind/.app.ts.tmp" "$bind/app.ts"
sleep 0.6
app_log=$($D exec "$container" cat /tmp/app.log 2>/dev/null || true)
echo "$app_log" | grep -q "r1:.*e.*/w/app.ts" || fail "safe-write rename missed ATTRIB: $app_log"
echo "$app_log" | grep -q "r1:.*D.*/w/app.ts" || fail "safe-write rename missed DELETE_SELF: $app_log"

# 3. After re-watching (r2), another in-place write must be seen on the new inode.
sleep 0.3
echo "v3" > "$bind/app.ts"
sleep 0.5
app_log=$($D exec "$container" cat /tmp/app.log 2>/dev/null || true)
echo "$app_log" | grep -q "r2:.*c.*/w/app.ts:v3" || fail "post-rename in-place write missed on re-watched inode: $app_log"

# 4. A second consecutive safe-write rename must also emit DELETE_SELF.
echo "v4" > "$bind/.app.ts.tmp2"
mv "$bind/.app.ts.tmp2" "$bind/app.ts"
sleep 0.6
app_log=$($D exec "$container" cat /tmp/app.log 2>/dev/null || true)
echo "$app_log" | grep -q "r2:.*D.*/w/app.ts" || fail "second safe-write rename missed DELETE_SELF: $app_log"

# 5. Edge case: safe-write replacement with identical byte length.
echo "diff" > "$bind/.same.ts.tmp"
mv "$bind/.same.ts.tmp" "$bind/same.ts"
sleep 0.6
same_log=$($D exec "$container" cat /tmp/same.log 2>/dev/null || true)
echo "$same_log" | grep -q "D.*/w/same.ts" || fail "same-size safe-write missed DELETE_SELF: $same_log"

# 6. Edge case: first-ever event on a pre-existing file is a safe-write rename.
echo "pre1" > "$bind/.pre.ts.tmp"
mv "$bind/.pre.ts.tmp" "$bind/pre.ts"
sleep 0.6
pre_log=$($D exec "$container" cat /tmp/pre.log 2>/dev/null || true)
echo "$pre_log" | grep -q "D.*/w/pre.ts" || fail "first-event safe-write on pre-existing file missed DELETE_SELF: $pre_log"

# 7. Edge case: hard-linked file replaced by rename emits ATTRIB without false DELETE_SELF.
echo "hl0" > "$bind/hl.ts"
ln "$bind/hl.ts" "$bind/hl-link.ts"
sleep 0.3
$D exec -d "$container" sh -c 'inotifyd - "/w/hl.ts:cweD" | while IFS= read -r line; do echo "$line" >> /tmp/hl.log; done'
sleep 0.3
echo "hl1" > "$bind/.hl.ts.tmp"
mv "$bind/.hl.ts.tmp" "$bind/hl.ts"
sleep 0.6
hl_log=$($D exec "$container" cat /tmp/hl.log 2>/dev/null || true)
echo "$hl_log" | grep -q "e.*/w/hl.ts" || fail "hard-linked safe-write missed ATTRIB: $hl_log"
echo "$hl_log" | grep -q "D.*/w/hl.ts" && fail "hard-linked safe-write falsely emitted DELETE_SELF while another link existed: $hl_log"

# 8. Edge case (READDIRPLUS path): listing the directory right after safe-write
# before FSEvents arrives must still notify the old inode's watch via fuse_direntplus_link.
echo "rd0" > "$bind/rd.ts"
sleep 0.3
$D exec -d "$container" sh -c 'inotifyd - "/w/rd.ts:cweD" | while IFS= read -r line; do echo "$line" >> /tmp/rd.log; done'
sleep 0.3
echo "rd1" > "$bind/.rd.ts.tmp"
mv "$bind/.rd.ts.tmp" "$bind/rd.ts"
$D exec "$container" ls -la /w >/dev/null
sleep 0.5
rd_log=$($D exec "$container" cat /tmp/rd.log 2>/dev/null || true)
echo "$rd_log" | grep -q "D.*/w/rd.ts" || fail "safe-write discovered via READDIRPLUS missed DELETE_SELF: $rd_log"

if [ "$failed" = 0 ]; then
  echo "PASS single-file inotify watches received ATTRIB+DELETE_SELF across editor safe-write renames"
fi
exit "$failed"
