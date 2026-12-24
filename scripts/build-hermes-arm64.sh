#!/usr/bin/env bash
# Build static Linux ARM64 musl binaries (agent-hook-cli + hermes-guard) for or-sgarm
# without leaving behind Docker containers or tagged images.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"

OUT_DIR="${1:-}"
if [ -z "$OUT_DIR" ]; then
  echo "Usage: $0 <output-dir> [build-id]" >&2
  exit 2
fi

if [ -n "${2:-}" ]; then
  BUILD_ID="$2"
elif [ -n "${BUILD_ID:-}" ]; then
  BUILD_ID="$BUILD_ID"
else
  COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo 0.1.0)"
  if [ -n "$(git status --porcelain 2>/dev/null || true)" ]; then
    DIRTY_HASH="$({ git status --porcelain; git diff HEAD; } 2>/dev/null | (shasum -a 256 2>/dev/null || sha256sum 2>/dev/null || echo dirty) | awk '{print substr($1,1,7)}')"
    BUILD_ID="${COMMIT}-dirty-${DIRTY_HASH:-dirty}"
  else
    BUILD_ID="$COMMIT"
  fi
fi
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

docker buildx build \
  --platform linux/arm64 \
  --file "$ROOT_DIR/deploy/hermes-unified/Dockerfile" \
  --build-arg "BUILD_ID=$BUILD_ID" \
  --target export \
  --output "type=local,dest=$OUT_DIR" \
  "$ROOT_DIR"

for bin in agent-hook-cli hermes-guard; do
  if [ ! -x "$OUT_DIR/$bin" ]; then
    echo "Expected executable not produced: $OUT_DIR/$bin" >&2
    exit 1
  fi
done

echo "Built static linux/arm64 Hermes binaries in $OUT_DIR (BUILD_ID=$BUILD_ID):"
ls -lh "$OUT_DIR/agent-hook-cli" "$OUT_DIR/hermes-guard"
