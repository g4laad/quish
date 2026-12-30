#!/usr/bin/env bash
set -euo pipefail
# Try dist/sign-rpms.sh with a throwaway key on copies of the RPMs in the directory
# $1, since the real key can only be used in a release.
cd "$(dirname "$0")/../.."
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cp "$1"/*.rpm "$dir/"

key() {
    export GNUPGHOME=$dir/$1
    mkdir -m700 "$GNUPGHOME"
    gpg --batch --quiet --pinentry-mode loopback --passphrase 'a test' \
        --quick-generate-key "quish packages ($1)" rsa4096 sign 1d
    gpg --armor --export >"$dir/$1.asc"
    gpg --batch --pinentry-mode loopback --passphrase 'a test' --armor --export-secret-keys
    gpgconf --kill all
}
RPM_SIGNING_KEY=$(key test)
other=$(key other)
export RPM_SIGNING_KEY RPM_SIGNING_PASSPHRASE='a test'

if RPM_SIGNING_KEY=$other dist/sign-rpms.sh "$dir/test.asc" "$dir"/*.rpm; then
    echo 'signed with a key that is not the published one' >&2
    exit 1
fi
if RPM_SIGNING_PASSPHRASE=wrong dist/sign-rpms.sh "$dir/test.asc" "$dir"/*.rpm; then
    echo 'signed without the passphrase' >&2
    exit 1
fi
dist/sign-rpms.sh "$dir/test.asc" "$dir"/*.rpm
dist/test/signed-rpms.sh "$dir/test.asc" "$dir"/*.rpm
