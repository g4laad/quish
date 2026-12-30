#!/usr/bin/env bash
set -euo pipefail
# Install the packages in new Debian and Fedora containers, start quishd with the
# settings that they ship, and log in with a key. Takes the directories that contain
# the .deb and .rpm files.
debs=$(realpath "$1") rpms=$(realpath "$2")

login='
set -euo pipefail
quish --version
useradd --create-home alice
mkdir -p /run/quishd
[ -d /var/lib/quishd ] || install -d -m700 /var/lib/quishd
pin=$(quishd --provision-host-key /var/lib/quishd/host_key.der | grep -oE "[0-9a-f]{64}")
quishd --config /etc/quish/server.toml --check-config
quishd --config /etc/quish/server.toml >/tmp/log 2>&1 &
quish keygen --no-passphrase >/dev/null 2>&1
dir=/home/alice/.config/quish
install -d -o alice -g alice /home/alice/.config "$dir"
install -m600 -o alice -g alice ~/.config/quish/id_mldsa44_ed25519.pub "$dir/authorized_keys"
quish known-hosts add localhost:443 "$pin"
for _ in $(seq 50); do grep -q "quishd listening" /tmp/log && break; sleep 0.1; done
run() { quish -i ~/.config/quish/id_mldsa44_ed25519 alice@localhost:443 "$@"; }
[ "$(run id -un)" = alice ] || { cat /tmp/log; exit 1; }
quish cp -i ~/.config/quish/id_mldsa44_ed25519 -P 443 /etc/quish alice@localhost:copy
[ "$(run cat copy/server.toml | sha256sum)" = "$(sha256sum </etc/quish/server.toml)" ]
echo "logged in on $(uname -m)"
'

echo 'Debian'
podman run --rm -v "$debs:/packages:ro" docker.io/library/debian:trixie bash -c "
    apt-get update -qq && apt-get install -y -qq /packages/*.deb >/dev/null
    $login"

echo 'Fedora'
# They are signed only for a release, after this.
podman run --rm -v "$rpms:/packages:ro" registry.fedoraproject.org/fedora:45 bash -c "
    dnf install -y -q pam systemd shadow-utils 2>/dev/null
    rpm --install --nosignature /packages/*.rpm
    $login"
