#!/usr/bin/env bash
# build_binaries.sh — compile agent and audit binaries for linux/amd64
# Run this on your Mac before building/deploying the Docker image.
#
# Requires: Docker with buildx (comes with Docker Desktop)
# Output:   dist/audit   — scanner binary (never distributed to customers)
#           dist/agent   — agent binary   (shipped to customers via bundle.tar.gz)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$REPO_ROOT/dist"
mkdir -p "$DIST"

# The build installs a hash-verified custom Pillow wheel (UNAPPROVED; see
# docs/PILLOW_NATIVE_PROOF_REVIEW.md). There is no fallback to the PyPI Pillow.
# Set ARCKON_PILLOW_WHEELHOUSE to a directory containing the reviewed linux wheel.
if [ -z "${ARCKON_PILLOW_WHEELHOUSE:-}" ] || [ ! -d "$ARCKON_PILLOW_WHEELHOUSE" ]; then
  echo "ERROR: set ARCKON_PILLOW_WHEELHOUSE to a directory with the verified Pillow wheel." >&2
  exit 1
fi

echo "==> Building linux/amd64 binaries via Docker buildx..."

# Use a temporary builder container with Nuitka to cross-compile for linux/amd64.
# This avoids needing GCC/Nuitka installed locally and ensures the binary
# matches the target platform regardless of whether you're on Apple Silicon.

docker buildx build \
  --platform linux/amd64 \
  --build-context "pillow_wheelhouse=$ARCKON_PILLOW_WHEELHOUSE" \
  --file "$REPO_ROOT/scripts/Dockerfile.build" \
  --output "type=local,dest=$DIST" \
  "$REPO_ROOT"

echo ""
echo "==> Built binaries:"
ls -lh "$DIST"/audit "$DIST"/agent 2>/dev/null || echo "  WARNING: one or both binaries missing"
echo ""
echo "==> Done. Run 'docker compose build' to bake them into the server image."
