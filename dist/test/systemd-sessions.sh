#!/usr/bin/env bash
# Checks what pam_systemd changes, in the test image booted with systemd (see
# run-privsep-e2e.sh): each shell and command gets a logind session of its own,
# outside quishd.service.
set -euo pipefail
cd "$(dirname "$0")/../.."

fail() { echo "FAILED: $*"; journalctl --no-pager -n 40; exit 1; }
# Retry for up to 10 seconds.
eventually() { for _ in $(seq 100); do ! "$@" >/dev/null 2>&1 || return 0; sleep 0.1; done; return 1; }
not() { ! "$@"; }
now() { date +%s%N; }

host=quishtest@127.0.0.1:4433
export QUISH_PASSWORD=quishtestpw
install -m755 target/release/quishd target/release/quish /usr/bin/
install -Dm644 dist/systemd/quishd.service /usr/lib/systemd/system/quishd.service
install -d /etc/quish
sed 's/^listen = .*/listen = "127.0.0.1:4433"/' dist/server.toml >/etc/quish/server.toml
install -d -m700 /var/lib/quishd
pin=$(quishd --provision-host-key /var/lib/quishd/host_key.der)
quish known-hosts add 127.0.0.1:4433 "$pin"
eventually systemctl is-active systemd-logind || fail "no logind"
systemctl daemon-reload
systemctl start quishd

sessions() { loginctl list-sessions --no-legend | grep -c quishtest || true; }
no_sessions() { [ "$(sessions)" = 0 ]; }
running() { pgrep -xf "$1"; }
service_pid() { systemctl show -P MainPID quishd; }

echo '== a command has its own session, which ends with it'
eventually quish $host true || fail "cannot log in"
eventually no_sessions || fail "session left behind"
out=$(quish $host 'cat /proc/self/cgroup; echo "id=$XDG_SESSION_ID runtime=$XDG_RUNTIME_DIR"; loginctl show-session "$XDG_SESSION_ID" -p Class -p Type -p Service -p Remote -p RemoteHost -p Leader')
echo "$out"
grep -q 'session-.*\.scope' <<<"$out" || fail "not in a session scope"
! grep -q 'quishd\.service' <<<"$out" || fail "still in the service"
grep -q 'Service=quish' <<<"$out" || fail "logind does not know the service"
grep -q 'Class=user' <<<"$out" || fail "logind takes it for a background job"
eventually no_sessions || fail "session left behind"

echo '== copies stay in the service'
truncate -s 20G /home/quishtest/sparse
quish cp -q -P 4433 quishtest@127.0.0.1:sparse /var/tmp/sparse 2>/dev/null &
copy=$!
eventually running 'quishd --internal-run-session' || fail "no copy"
grep -q 'quishd\.service' "/proc/$(pgrep -xf 'quishd --internal-run-session' | head -1)/cgroup" ||
    fail "a copy left the service"
no_sessions || fail "a copy opened a session"
kill $copy; wait $copy || true
rm -f /home/quishtest/sparse /var/tmp/sparse

echo '== log lines of users are not part of the service'
quish $host 'logger from-a-user'
sleep 1
journalctl --no-pager | grep -q from-a-user || fail "no user log line at all"
! journalctl --no-pager -u quishd | grep -q from-a-user || fail "user log line in the unit"

echo '== a restart ends commands, but not jobs left behind'
quish $host 'nohup sleep 1001 >/dev/null 2>&1 &'
quish $host 'sleep 1002' &
eventually running 'sleep 1002' || fail "no command"
running 'sleep 1001' >/dev/null || fail "the job ended with its command"
systemctl restart quishd
eventually not running 'sleep 1002' || fail "a command survived a restart"
running 'sleep 1001' >/dev/null || fail "a job did not survive a restart"
pkill -xf 'sleep 1001'
wait || true

echo '== losing the monitor ends every session'
eventually quish $host true || fail "cannot log in"
quish $host 'sleep 1003' &
eventually running 'sleep 1003' || fail "no command"
kill -KILL "$(service_pid)"
eventually not running 'sleep 1003' || fail "a command survived the monitor"
wait || true
eventually no_sessions || fail "session left behind"

echo '== time per command'
measure() {
    # quishd admits only two new connections per second after a burst.
    sleep 10
    local start; start=$(now)
    for _ in $(seq 10); do quish $host true; done
    echo "$1: $((($(now) - start) / 10000000)) ms"
}
measure 'with a logind session'
sed -i 's/^session.*pam_systemd/#&/' /etc/pam.d/common-session
measure 'without'
echo 'systemd sessions: ok'
