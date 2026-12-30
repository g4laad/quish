#!/usr/bin/env bash
set -euo pipefail
# Install signed RPMs on Fedora as a user does. Takes the public key, which must be
# necessary and sufficient, and the packages for this machine.
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cp "$1" "$dir/key.asc"
shift
cp "$@" "$dir/"
chmod -R a+rX "$dir"

podman run --rm -v "$dir:/packages:ro" registry.fedoraproject.org/fedora:45 bash -c '
set -euo pipefail
dnf install -y -q pam systemd 2>/dev/null
refused() {
    if rpm --upgrade "$@" 2>/tmp/error; then
        echo "installed without a valid signature: $*" >&2
        exit 1
    fi
    grep -q "does not verify" /tmp/error || { cat /tmp/error >&2; exit 1; }
}
refused /packages/*.rpm
rpm --import /packages/key.asc
for package in /packages/*.rpm; do
    cp "$package" /tmp/altered.rpm
    byte=$(($(stat -c %s /tmp/altered.rpm) / 2))
    old=$(od -An -tu1 -j "$byte" -N 1 /tmp/altered.rpm)
    printf "\\x$(printf %x $((old ^ 1)))" |
        dd of=/tmp/altered.rpm bs=1 seek="$byte" conv=notrunc status=none
    refused /tmp/altered.rpm
done
rpm --upgrade /packages/*.rpm
quish --version
'
