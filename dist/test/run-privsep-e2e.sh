#!/usr/bin/env bash
set -euo pipefail
# Run rootless by default. For rootful Podman, invoke this script with sudo.
cd "$(dirname "$0")/../.."
podman build -t quish-privsep-e2e -f dist/test/Containerfile .
podman run --rm quish-privsep-e2e

echo 'PAM policy of the RPM on Fedora'
podman build -t quish-privsep-e2e-fedora -f dist/test/Containerfile.fedora .
podman run --rm quish-privsep-e2e-fedora

echo 'Sessions on a host with systemd'
container=$(podman run --detach --rm --systemd=always quish-privsep-e2e /sbin/init)
trap 'podman kill "$container" >/dev/null' EXIT
podman exec "$container" bash dist/test/systemd-sessions.sh
