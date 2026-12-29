#!/usr/bin/env bash
set -euo pipefail
# Collect the licences of the libraries in each release binary. The packages
# install the result. Needs `cargo install --locked cargo-about --features cli`.
cd "$(dirname "$0")/.."
mkdir -p target/release

notices() {
    local crate=$1 out=$PWD/target/release/$2-third-party-licenses.txt
    shift 2
    # From the crate's directory, or --features would apply to the workspace root.
    (cd "$crate" && cargo about generate --locked --fail "$@" \
        --config ../about.toml --output-file "$out" ../dist/third-party.hbs)
    # Without a recognised licence file, cargo-about falls back to a template that
    # lacks the copyright holder.
    if grep -nE '<(year|owner|copyright holders)>' "$out"; then
        echo "$out: name the licence file of these crates in about.toml" >&2
        exit 1
    fi
}

notices quish-client quish
notices quish-server quishd --features pam
