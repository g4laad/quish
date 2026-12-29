#!/usr/bin/env bash
set -euo pipefail
# Compare the working tree with a baseline revision (default: the last release)
# under many new connections, without and with PAM. Takes about 25 minutes. Run
# rootless by default. For rootful Podman, invoke this script with sudo.
cd "$(dirname "$0")/../.."
baseline=${1:-$(git describe --tags --abbrev=0)}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/source"
git archive "$baseline" | tar x -C "$work/source"
echo "baseline $(git rev-parse "$baseline^{commit}"), candidate $(git describe --always --dirty)"

podman build -t quish-privsep-e2e -f dist/test/Containerfile .
podman run --rm -v "$work:/work:Z" quish-privsep-e2e bash -euc '
    for build in baseline candidate; do
        [ $build = candidate ] || cd /work/source
        for features in "" pam; do
            CARGO_TARGET_DIR=/tmp/$build cargo build --locked --release -p quish-server --features "$features"
            cp /tmp/$build/release/quishd "/work/$build$features"
        done
        cd /src
    done
    CARGO_TARGET_DIR=/tmp/candidate cargo build --locked --release -p quish-server --example load
    cp /tmp/candidate/release/examples/load /work/'
for features in '' pam; do
    echo "== ${features:-without pam}"
    podman run --rm --network=none -v "$work:/work:Z" quish-privsep-e2e \
        /work/load "/work/baseline$features" "/work/candidate$features"
done
