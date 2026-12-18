#!/usr/bin/env bash
# Loads the VaultLine simulator image (linux/amd64) into your local Docker.
set -euo pipefail

IMAGE="ghcr.io/cryptonext-security/vaultline-sim:1.0.0"
ARCHIVE="$(cd "$(dirname "$0")/.." && pwd)/simulator/vaultline-sim-1.0.0.tar"
SHA256="1014f41550516fdd2f4e5d0172405191d5c8d25a4293cfd349f5f535dffc8258"

command -v docker >/dev/null || { echo "error: docker not found, see README.md step 3" >&2; exit 1; }

if command -v sha256sum >/dev/null; then
  actual=$(sha256sum "$ARCHIVE" | cut -d' ' -f1)
else
  actual=$(shasum -a 256 "$ARCHIVE" | cut -d' ' -f1)
fi
if [ "$actual" != "$SHA256" ]; then
  echo "error: $ARCHIVE is corrupted or modified (sha256 $actual, expected $SHA256)" >&2
  exit 1
fi

docker load -i "$ARCHIVE"

echo
echo "Start the simulator with:"
echo "  docker run --rm --platform linux/amd64 -p 8085:8085 $IMAGE"
