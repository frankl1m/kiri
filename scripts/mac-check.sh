#!/usr/bin/env bash
# Type-checks Kiri's macOS code, its tests included, on a computer that isn't
# a Mac: in a Linux container, for Apple silicon and Intel. It needs nothing
# of Apple's: the C parts (ring, zstd) are replaced by empty files, so nothing
# is linked or run. It finds what doesn't compile; what the code does still
# needs a Mac.
#   scripts/mac-check.sh [folder of the sources, this repository if left out]
set -euo pipefail
src=$(cd "${1:-$(dirname "$0")/..}" && { pwd -W 2>/dev/null || pwd; })
command -v docker >/dev/null || PATH="$PATH:$(cygpath -u "${LOCALAPPDATA:-}" 2>/dev/null)/Programs/DockerDesktop/resources/bin"
MSYS_NO_PATHCONV=1 docker run --rm -i --cpus 4 --memory 7g --tmpfs /t:exec,size=4g \
  -v "$src:/src:ro" -v kiri-mac-check:/usr/local/cargo/registry -w /src rust:1-bookworm bash -s <<'IN'
set -euo pipefail
mkdir /fake
printf '%s\n' '#!/bin/sh' 'while [ $# -gt 0 ]; do [ "$1" = -o ] && { : > "$2"; exit 0; }; shift; done' > /fake/cc
printf '%s\n' '#!/bin/sh' 'for a in "$@"; do case "$a" in *.a) printf "!<arch>\n" > "$a";; esac; done' > /fake/ar
chmod +x /fake/cc /fake/ar
export SDKROOT=/fake CARGO_TARGET_DIR=/t CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
rc=0
for t in aarch64-apple-darwin x86_64-apple-darwin; do
  rustup -q target add "$t" 2>/t/log || { cat /t/log; exit 1; }
  u=${t//-/_}
  export "CC_$u=/fake/cc" "CXX_$u=/fake/cc" "AR_$u=/fake/ar"
  # kiri-init is the Linux agent and kiri-win is Windows'.
  if cargo check --locked --workspace --exclude kiri-init --exclude kiri-win --tests --target "$t" --message-format short > /t/log 2>&1; then
    echo "$t: ok, $(grep -c ': warning' /t/log || true) warnings"
  else
    rc=1; echo "$t: FAILED"; grep -m 40 error /t/log || tail -n 40 /t/log
  fi
done
exit $rc
IN
