#!/usr/bin/env bash
# Download the pinned Caido CLI into containers/vendor/ for the sandbox build.
#
# The Docker build network cannot always reach caido.download (it fails at the
# response-header stage on some hosts), while the host can. So the binary is
# fetched here, verified against Caido's published SHA-512, and the Dockerfile
# copies it in. The build never depends on caido.download.
#
# Usage (from the repository root):  bash scripts/fetch-caido.sh [arch]
#   arch: x86_64 (default) or aarch64
# Bump the version in containers/caido.version (and its hashes) to upgrade.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PIN="$ROOT/containers/caido.version"
VENDOR="$ROOT/containers/vendor"
ARCH="${1:-x86_64}"

# shellcheck disable=SC1090
. "$PIN"   # CAIDO_VERSION, CAIDO_SHA512_X86_64, CAIDO_SHA512_AARCH64

case "$ARCH" in
  x86_64) EXPECTED="$CAIDO_SHA512_X86_64" ;;
  aarch64) EXPECTED="$CAIDO_SHA512_AARCH64" ;;
  *) echo "unsupported arch: $ARCH" >&2; exit 2 ;;
esac

NAME="caido-cli-v${CAIDO_VERSION}-linux-${ARCH}.tar.gz"
URL="https://caido.download/releases/v${CAIDO_VERSION}/${NAME}"
OUT="$VENDOR/$NAME"
mkdir -p "$VENDOR"

verify() {
  python3 - "$1" "$EXPECTED" <<'PY' 2>/dev/null || python - "$1" "$EXPECTED" <<'PY'
import base64, hashlib, sys
digest = base64.b64encode(hashlib.sha512(open(sys.argv[1], "rb").read()).digest()).decode()
sys.exit(0 if digest == sys.argv[2] else 1)
PY
import base64, hashlib, sys
digest = base64.b64encode(hashlib.sha512(open(sys.argv[1], "rb").read()).digest()).decode()
sys.exit(0 if digest == sys.argv[2] else 1)
PY
}

if [ -s "$OUT" ] && verify "$OUT"; then
  echo "already present and verified: containers/vendor/$NAME"
  exit 0
fi

echo "downloading Caido CLI v${CAIDO_VERSION} (${ARCH}) ..."
for attempt in 1 2 3 4 5; do
  if curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 -o "$OUT.part" "$URL"; then
    break
  fi
  echo "attempt $attempt failed; retrying" >&2
  sleep 3
done
[ -s "$OUT.part" ] || { echo "download failed: $URL" >&2; exit 1; }

if ! verify "$OUT.part"; then
  rm -f "$OUT.part"
  echo "SHA-512 mismatch for $NAME — refusing to use it." >&2
  exit 1
fi
mv "$OUT.part" "$OUT"
echo "verified: containers/vendor/$NAME"
