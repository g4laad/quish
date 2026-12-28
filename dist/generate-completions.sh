#!/usr/bin/env bash
set -euo pipefail
# Write the shell completions that the client packages install. Needs a release
# build of `quish`.
cd "$(dirname "$0")/.."
mkdir -p target/completions
for shell in bash zsh fish; do
    target/release/quish completions "$shell" > "target/completions/quish.$shell"
done
