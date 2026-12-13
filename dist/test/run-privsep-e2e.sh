#!/usr/bin/env bash
set -euo pipefail
# Run rootless by default. For rootful Podman, invoke this script with sudo.
cd "$(dirname "$0")/../.."
podman build -t quish-privsep-e2e -f dist/test/Containerfile .
podman run --rm quish-privsep-e2e
