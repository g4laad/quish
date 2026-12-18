#!/usr/bin/env python3
"""Linux, Python 3.9+. Run after cargo build --locked --release --workspace.

Each sample runs three separate `quish` commands against a rootless dev server.
Report medians, including CLI startup and (for exit) actual master termination.
"""

import argparse
import ctypes
import os
import re
import secrets
import select
import selectors
import signal
import socket
import subprocess
import tempfile
import threading
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from statistics import median
from time import monotonic, sleep


ROOT = Path(__file__).resolve().parents[2]
RELEASE = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "release"


def relay(front, server, delay, stop):
    # One upstream socket per client: direct and master traffic can overlap.
    # Queue both directions by delivery time, without sleeping per datagram.
    upstream = {}
    pending = deque()
    with selectors.DefaultSelector() as poll, ExitStack() as sockets:
        poll.register(front, selectors.EVENT_READ)
        while not stop.is_set():
            while pending and pending[0][0] <= monotonic():
                _, sock, addr, data = pending.popleft()
                sock.sendto(data, addr)
            timeout = min(0.1, pending[0][0] - monotonic()) if pending else 0.1
            for key, _ in poll.select(timeout):
                data, peer = key.fileobj.recvfrom(65535)
                if key.fileobj is front:
                    if peer not in upstream:
                        sock = sockets.enter_context(socket.socket(type=socket.SOCK_DGRAM))
                        sock.connect(server)
                        poll.register(sock, selectors.EVENT_READ, peer)
                        upstream[peer] = sock
                    dest, addr = upstream[peer], server
                else:
                    dest, addr = front, key.data
                pending.append((monotonic() + delay, dest, addr, data))


@contextmanager
def endpoint(server, rtt_ms):
    if not rtt_ms:
        yield server
        return
    with socket.socket(type=socket.SOCK_DGRAM) as front, ThreadPoolExecutor(1) as pool:
        front.bind(("127.0.0.1", 0))
        stop = threading.Event()
        worker = pool.submit(relay, front, server, rtt_ms / 2000, stop)
        try:
            yield front.getsockname()
        finally:
            stop.set()
            worker.result()


def ready(daemon, log):
    deadline = monotonic() + 10
    startup = ""
    while daemon.poll() is None and monotonic() < deadline:
        startup += log.read()
        pin = re.search(r"fingerprint=([0-9a-fA-F]{64})", startup)
        port = re.search(r"quishd listening.*127\.0\.0\.1:(\d+)", startup)
        if pin and port:
            return ("127.0.0.1", int(port[1])), pin[1]
        sleep(0.01)
    raise RuntimeError("quishd did not report its address and certificate pin")


def sample(env, log):
    def cli(*args, password=False):
        return subprocess.check_output(
            [RELEASE / "quish", *args], stdin=subprocess.DEVNULL, start_new_session=True,
            env=dict(env, QUISH_PASSWORD="test") if password else env, timeout=15, text=True,
        )

    times = {}
    connections = set()
    for mode in ("auto", "require", "no"):
        start = monotonic()
        output = cli("--control-master", mode, "bench", "printf ok", password=mode != "require")
        times[mode] = (monotonic() - start) * 1000
        if output != "ok":
            raise RuntimeError(f"unexpected {mode} command output: {output!r}")

        # Observe the daemon, not just the timing. A warm command must neither
        # handshake nor log in; direct must bypass the still-live master.
        events = re.findall(
            r"(connection established|quish session authenticated).*?conn_id=(\d+)", log.read()
        )
        if mode == "require":
            if events:
                raise RuntimeError(f"warm command reconnected: {events}")
            continue
        conn = events[0][1] if events else None
        expected = [("connection established", conn), ("quish session authenticated", conn)]
        if events != expected or conn in connections:
            raise RuntimeError(f"expected one fresh handshake and login for {mode}: {events}")
        connections.add(conn)

    status = cli("control", "check", "bench").split()
    fields = dict(item.split("=") for item in status[1:])
    if fields["active"] != "0" or fields["idle"] == "-":
        raise RuntimeError("master not idle")
    pid = int(fields["pid"])
    proc = Path(f"/proc/{pid}")
    rss = int(re.search(r"VmRSS:\s+(\d+)", (proc / "status").read_text())[1])
    fds = len(os.listdir(proc / "fd"))

    pidfd = os.pidfd_open(pid)
    try:
        start = monotonic()
        cli("control", "exit", "bench")
        if not select.select([pidfd], [], [], 5)[0] or os.waitpid(pid, 0)[1] != 0:
            raise RuntimeError("master did not exit cleanly")
        elapsed = (monotonic() - start) * 1000
    finally:
        os.close(pidfd)
    if any(p.is_socket() for p in (env["XDG_RUNTIME_DIR"] / "quish").iterdir()):
        raise RuntimeError("master left a socket behind")
    return times["auto"], times["require"], times["no"], rss, fds, elapsed


def measure(home, rtt_ms, count):
    env = dict(HOME=home, XDG_RUNTIME_DIR=home, SHELL="/bin/bash", PATH=os.defpath)
    config = home / ".config/quish"
    config.mkdir(parents=True, mode=0o700)
    # Dev mode accepts any password. Keep the random path out of process listings.
    path = f'path = "/{secrets.token_hex(24)}"\n'
    (home / "server.toml").write_text(path)
    cmd = [
        RELEASE / "quishd", "--listen", "127.0.0.1:0", "--dev-insecure-user", "bench",
        "--config", home / "server.toml",
    ]
    with (home / "log").open("w") as out, (home / "log").open() as log, subprocess.Popen(
        cmd, env=env, stdout=out, stdin=subprocess.DEVNULL,
    ) as daemon:
        try:
            server, pin = ready(daemon, log)
            with endpoint(server, rtt_ms) as (host, port):
                (config / "known_hosts").write_text(f"{host}:{port} {pin}\n")
                (config / "config.toml").write_text(
                    f'[hosts.bench]\nhost = "{host}"\nport = {port}\nuser = "bench"\n'
                    f'control_persist = "30s"\n{path}'
                )
                rows = [sample(env, log) for _ in range(count)]
        finally:
            daemon.kill()
    cold, warm, direct, rss, fds, teardown = map(median, zip(*rows))
    print(
        f"mux injected_rtt_ms={rtt_ms} n={count} median cold_auto_ms={cold:.2f} "
        f"warm_require_ms={warm:.2f} direct_no_ms={direct:.2f} idle_rss_kib={rss:g} "
        f"idle_fds={fds:g} exit_ms={teardown:.2f}",
        flush=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--rtt-ms", type=int, default=40)
    args = parser.parse_args()
    if args.samples < 1 or args.rtt_ms < 1:
        parser.error("samples and injected RTT must be positive")
    # Adopt detached masters so we can wait for their exit status and clean up
    # even if a starter times out before we learn the PID from control check.
    if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise RuntimeError("cannot adopt detached masters")
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    os.umask(0o077)
    for rtt in (0, args.rtt_ms):
        with tempfile.TemporaryDirectory(dir="/tmp") as home:
            try:
                measure(Path(home), rtt, args.samples)
            finally:
                while children := Path("/proc/thread-self/children").read_text().split():
                    for pid in map(int, children):
                        os.kill(pid, signal.SIGKILL)
                        os.waitpid(pid, 0)


if __name__ == "__main__":
    main()
