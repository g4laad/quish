#!/usr/bin/env bash
set -euo pipefail
# Sign the given RPMs in place with the key in $RPM_SIGNING_KEY, whose public half
# is the file $1. Fails if any of them does not end up with a valid signature.
# Needs gpg and rpmsign, from Ubuntu's gnupg and rpm packages.
public=$(realpath "$1")
shift
: "${RPM_SIGNING_KEY:?the secret of the environment \`release\` is missing}"
: "${RPM_SIGNING_PASSPHRASE:?the secret of the environment \`release\` is missing}"

umask 077
dir=$(mktemp -d)
export GNUPGHOME=$dir/gnupg
trap 'gpgconf --kill all; rm -rf "$dir"' EXIT
mkdir "$GNUPGHOME" "$dir/rpmdb"
passphrase=$dir/passphrase
printf %s "$RPM_SIGNING_PASSPHRASE" >"$passphrase"
unlock=(--batch --pinentry-mode loopback --passphrase-file "$passphrase")

fingerprint() { awk -F: '/^fpr/ { print $10; exit }'; }
gpg --quiet "${unlock[@]}" --import <<<"$RPM_SIGNING_KEY"
key=$(gpg --batch --list-secret-keys --with-colons | fingerprint)
expected=$(gpg --batch --show-keys --with-colons "$public" | fingerprint)
if [ "$key" != "$expected" ]; then
    echo "the signing key $key is not the published one, $expected" >&2
    exit 1
fi

# Ubuntu's rpm looks for gpg in another place.
rpmsign --define '__gpg /usr/bin/gpg' --define "_gpg_name $key" \
    --define "_gpg_sign_cmd_extra_args ${unlock[*]}" --addsign "$@"

rpmkeys --dbpath "$dir/rpmdb" --import "$public"
for package in "$@"; do
    # Without a signature this succeeds, too, but does not mention any.
    checked=$(rpmkeys --dbpath "$dir/rpmdb" --checksig "$package")
    echo "$checked"
    [[ $checked == *'signatures OK' ]]
done
