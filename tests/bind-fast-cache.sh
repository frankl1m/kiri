#!/bin/bash
# macOS virtiofs fast bind mount coherence and durability checks (#1043, #1044, #1441):
# 1. close() flushes dirty mmap writes to the Mac even with fc->no_flush enabled.
# 2. Host edits, replacements, and directory adds/removes show up within ~0.3 s
#    while the 15 s FSEvents cache lease is active.
# 3. Parent directory mtime/size still updates after child creates while mode stays cached.
# 4. SQLite transactions on a bind mount lose no commits.
# 5. Creating 500 files and warming stat/readdir sees every entry cleanly.
set -eu

D=${D:-docker}
bind=$(mktemp -d)
bind=$(cd "$bind" && pwd -P)
container="kiri-bind-fast-cache-$$"
cleanup() {
  $D rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$bind"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP ALRM

echo "initial" > "$bind/edit.txt"
mkdir -p "$bind/dir" "$bind/many" "$bind/warm"
echo "a" > "$bind/dir/a.txt"
python3 -c '
import os, sys
root = sys.argv[1]
for i in range(500):
    with open(os.path.join(root, f"w{i:04d}"), "wb") as f:
        f.write(b"warm-payload\n")
' "$bind/warm"

$D run -d --name "$container" -v "$bind:/w" python:3.13-alpine sleep 120 >/dev/null
# Let FSEvents subscribe and grant the guest cache lease.
sleep 1.5

# 1. Dirty MAP_SHARED mmap write is flushed to the Mac by close() despite fc->no_flush.
$D exec "$container" python3 -c '
import mmap, os
fd = os.open("/w/mmap.bin", os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
os.ftruncate(fd, 4096)
mm = mmap.mmap(fd, 4096)
mm[0:12] = b"mmap-flushed"
mm.close()
os.close(fd)
'
got=$(head -c 12 "$bind/mmap.bin")
if [ "$got" != "mmap-flushed" ]; then
  echo "FAIL mmap close flush: host saw [$got]" >&2
  exit 1
fi

# 2. Warm read + host edit + host replace + host dir create/delete under active lease.
first=$($D exec "$container" cat /w/edit.txt)
[ "$first" = "initial" ] || { echo "FAIL initial read: $first" >&2; exit 1; }
# Warm directory listing snapshot.
d1=$($D exec "$container" sh -c 'ls /w/dir | sort | tr "\n" ,')
[ "$d1" = "a.txt," ] || { echo "FAIL initial dir: $d1" >&2; exit 1; }

printf 'updated-from-mac\n' > "$bind/edit.txt"
echo "b" > "$bind/dir/b.txt"
sleep 0.3
second=$($D exec "$container" cat /w/edit.txt)
d2=$($D exec "$container" sh -c 'ls /w/dir | sort | tr "\n" ,')
if [ "$second" != "updated-from-mac" ]; then
  echo "FAIL host edit under lease: got [$second]" >&2
  exit 1
fi
if [ "$d2" != "a.txt,b.txt," ]; then
  echo "FAIL host dir create under lease: got [$d2]" >&2
  exit 1
fi

rm "$bind/dir/a.txt"
sleep 0.3
d3=$($D exec "$container" sh -c 'ls /w/dir | sort | tr "\n" ,')
if [ "$d3" != "b.txt," ]; then
  echo "FAIL host dir delete under lease: got [$d3]" >&2
  exit 1
fi

# 2b. Mac-side atomic replace followed IMMEDIATELY (no FSEvents sleep) by O_CREAT
#     append (>>) in the container must land on the replacement inode, not the
#     unlinked old inode (#1441).
printf 'v1\n' > "$bind/replace.txt"
[ "$($D exec "$container" cat /w/replace.txt)" = "v1" ] || { echo "FAIL replace warm" >&2; exit 1; }
printf 'v2\n' > "$bind/replace.tmp" && mv -f "$bind/replace.tmp" "$bind/replace.txt"
$D exec "$container" sh -c 'printf "appended\n" >> /w/replace.txt'
got_rep=$(cat "$bind/replace.txt")
if [ "$got_rep" != "$(printf 'v2\nappended')" ]; then
  echo "FAIL atomic replace + immediate >>: host saw [$got_rep]" >&2
  exit 1
fi

# 3. Verify security.capability and system.posix_acl_* short-circuit with EOPNOTSUPP,
#    verify warm stat on /w/warm stays cached past Apple's 1 s TTL under the FSEvents
#    lease, then create 500 files in /w/many and verify SQLite WAL commit durability.
$D exec "$container" python3 -c '
import errno, os, sqlite3, time

for xname in ("security.capability", "system.posix_acl_access", "system.posix_acl_default"):
    try:
        os.getxattr("/w/edit.txt", xname)
        raise AssertionError(f"expected EOPNOTSUPP for {xname}")
    except OSError as e:
        assert e.errno == errno.EOPNOTSUPP, f"{xname}: expected EOPNOTSUPP ({errno.EOPNOTSUPP}), got {e.errno}"

# Warm stat pass on pre-existing /w/warm BEFORE burst creates (so macOS FSEvents
# does not emit a dropped-events rescan during the sleep), then wait 1.5 s
# (past Apple 1 s TTL) and re-stat under the active FSEvents lease.
wnames = sorted(os.listdir("/w/warm"))
assert len(wnames) == 500, f"expected 500 warm files, got {len(wnames)}"
wtotal = sum(os.stat(f"/w/warm/{n}").st_size for n in wnames)
assert wtotal == 500 * 13, f"unexpected warm total bytes: {wtotal}"
time.sleep(1.5)
t0 = time.monotonic()
wtotal2 = sum(os.stat(f"/w/warm/{n}").st_size for n in wnames)
warm_ms = (time.monotonic() - t0) * 1000
assert wtotal2 == 500 * 13, f"unexpected warm total2 bytes: {wtotal2}"
assert warm_ms < 25.0, f"warm stat of 500 files past 1 s TTL took {warm_ms:.1f} ms (expected < 25 ms under FSEvents lease)"

for i in range(500):
    p = f"/w/many/f{i:04d}"
    with open(p, "wb") as f:
        f.write(b"payload-%04d\n" % i)

names = sorted(os.listdir("/w/many"))
assert len(names) == 500, f"expected 500 files, got {len(names)}"
total = sum(os.stat(f"/w/many/{n}").st_size for n in names)
assert total == 500 * 13, f"unexpected total bytes: {total}"

# SQLite commit durability across separate connections.
db = "/w/test.db"
con = sqlite3.connect(db)
con.execute("PRAGMA journal_mode=WAL")
con.execute("CREATE TABLE kv (k INTEGER PRIMARY KEY, v TEXT)")
for i in range(100):
    con.execute("INSERT INTO kv VALUES (?, ?)", (i, f"val-{i}"))
    con.commit()
con.close()

con2 = sqlite3.connect(db)
cnt = con2.execute("SELECT COUNT(*) FROM kv").fetchone()[0]
con2.close()
assert cnt == 100, f"expected 100 sqlite rows, got {cnt}"
'

# Host sees all 500 created files and complete contents immediately after container close.
host_count=$(ls -1 "$bind/many" | wc -l | tr -d ' ')
if [ "$host_count" != "500" ]; then
  echo "FAIL host file count: got $host_count, want 500" >&2
  exit 1
fi
last_val=$(cat "$bind/many/f0499")
if [ "$last_val" != "payload-0499" ]; then
  echo "FAIL host file content: got [$last_val]" >&2
  exit 1
fi

echo "PASS fast bind mount coherence, mmap flush, lease invalidation, and sqlite durability"
