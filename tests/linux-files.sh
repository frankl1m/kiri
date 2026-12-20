#!/bin/bash
# The window's Files tab on a Linux host (#1346): the Linux engine (cargo
# xtask linux) runs in a privileged container as tests/linux-host.sh runs
# it, with its socket in a volume; ui/detail.rs's live_linux_files_tab, built
# for Linux with the window, then lists, previews and saves files of its
# containers through that socket.
set -eu
D=${D:-docker}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/target/linux/release}
N=${N:-kiri-linux-files}
[ -x "$BIN/kiri" ] || { echo "build first: cargo xtask linux"; exit 1; }
# shellcheck source=SCRIPTDIR/lib/images.sh
. "$(dirname "$0")/lib/images.sh"
kiri_seed_images alpine:latest || echo "linux-files: alpine could not be fetched"

# The test binary, for Linux with the window (GTK and WebKitGTK headers).
$D run --rm -v "$ROOT:/src" -v kiri-cargo-deb:/usr/local/cargo/registry -w /src \
  -e CARGO_TARGET_DIR=/src/target/linux-window-test rust:1-bookworm sh -c '
  apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends pkg-config libwebkit2gtk-4.1-dev >/dev/null &&
  mkdir -p /src/target/linux-window-test &&
  cargo test -p kiri --features window --no-run --message-format=json 2>/src/target/linux-window-test/build.log |
    grep "\"executable\":\"[^\"]*/deps/kiri-[0-9a-f]*\"" | sed "s/.*\"executable\":\"\([^\"]*\)\".*/\1/" > /src/target/linux-window-test/test-bin'
TEST=$(head -1 "$ROOT/target/linux-window-test/test-bin")
[ -n "$TEST" ] || { echo "linux-files: no test binary"; exit 1; }

$D rm -f "$N" >/dev/null 2>&1 || true
$D volume rm "$N-run" >/dev/null 2>&1 || true
$D run -d --name "$N" --privileged --tmpfs /run -v "$N":/var/lib/kiri -v "$N-store":/root/.local/share/kiri -v "$N-run":/root/.kiri/run \
  -v "$BIN:/opt/kiri:ro" -v "$ROOT/tests/lib/registry-certs.sh:/registry-certs.sh:ro" \
  alpine sh -c 'apk add -q docker-cli >/dev/null 2>&1; sh /registry-certs.sh; exec /opt/kiri/kiri daemon' >/dev/null
for _ in $(seq 180); do $D exec "$N" sh -c 'DOCKER_HOST=unix:///root/.kiri/run/docker.sock docker version' >/dev/null 2>&1 && break; sleep 1; done
$D cp "$(dirname "$0")/lib/images.sh" "$N":/images.sh >/dev/null
$D exec -e KIRI_TEST_REGISTRY="${KIRI_REG:-}" "$N" sh -c '. /images.sh; export DOCKER_HOST=unix:///root/.kiri/run/docker.sock; kiri_seed_images alpine:latest' >/dev/null

# lf-run: files of every kind under /data; lf-stopped: a stopped alpine.
$D exec "$N" sh -c 'export DOCKER_HOST=unix:///root/.kiri/run/docker.sock
docker rm -f lf-run lf-stopped >/dev/null 2>&1
docker run -d --name lf-run alpine sh -c "mkdir -p /data/sub && printf \"hi\n\" > /data/hello.txt && ln -s hello.txt /data/link && ln -s ../hello.txt /data/sub/up && head -c 1048576 /dev/zero > /data/big.bin && printf ok > \"/data/with space|bar\" && printf ok > /data/.hidden && printf \"long\n\" > /data/$(printf l%.0s $(seq 150)).txt && exec sleep 600" >/dev/null
docker create --name lf-stopped alpine true >/dev/null
for _ in $(seq 50); do docker exec lf-run test -f /data/.hidden 2>/dev/null && break; sleep 0.1; done'

rc=0
$D run --rm -v "$ROOT:/src:ro" -v "$N-run":/kiri-run -e KIRI_LIVE_FILES=1 -e KIRI_SOCKET=/kiri-run/docker.sock -e HOME=/tmp/home \
  rust:1-bookworm sh -c "apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends libwebkit2gtk-4.1-0 >/dev/null && mkdir -p /tmp/home && $TEST live_linux_files_tab --nocapture" || rc=$?
$D rm -f "$N" >/dev/null 2>&1
$D volume rm "$N" "$N-store" "$N-run" >/dev/null 2>&1 || true
exit $rc
