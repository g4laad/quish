#!/bin/sh
# Run by the deb and RPM scripts after an upgrade, which leaves the running quishd
# alone. Settings that the new version refuses would otherwise show at the next
# reboot, when nobody can log in to fix them. Never fails the installation.
config=${1:-/etc/quish/server.toml}

[ -e "$config" ] || exit 0
systemctl --quiet is-enabled quishd.service 2>/dev/null ||
    systemctl --quiet is-active quishd.service 2>/dev/null || exit 0

# An account lookup can hang, for example on a directory server.
output=$(timeout --kill-after=2 10 quishd --config "$config" --check-config 2>&1 </dev/null)
case $? in
0) exit 0 ;;
124 | 137) reason='the check did not finish within 10 seconds' ;;
*) reason='it would not start again' ;;
esac

cat >&2 <<EOF
WARNING: check the settings of quishd before you restart it or reboot: $reason.
$output
Correct $config, then run:
    quishd --config $config --check-config
EOF
exit 0
