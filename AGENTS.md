# quish

## Goal

Maintain a Linux-only remote shell over WebTransport (HTTP/3) with a small, privilege-separated
pre-auth surface. Both endpoints use quish’s own wire format, not ssh3 interop.

## Context and commands

Rust 2024 Cargo workspace. Build with `cargo build --release`; for PAM use
`cargo build --release --features pam -p quish-server`. PAM is off by default.

- `quish-proto`: wire types, postcard framing, size caps and headers; no I/O.
- `quish-tls`: QUIC TLS policy shared by both endpoints.
- `quish-webtransport`: the HTTP/3 connection and its one WebTransport session,
  shared by both endpoints. `wire.rs` parses everything an anonymous peer sends;
  its fuzz target is `session` in `quish-proto/fuzz`.
- `quish-auth`: registry, `UserPolicy`, PAM, public keys, OIDC and TOTP.
  Add auth methods via `AuthBackend` and registry dispatch.
- `quish-server` (`quishd`): `monitor/`, `worker.rs`, `ipc.rs`, `signproxy.rs`,
  `privdrop.rs`, `nofile.rs`, `transport/`, `channel/`, `ratelimit.rs` and
  `config.rs`.
  CLI flags override server TOML. `dist/` holds deployment and PAM files.
- `quish-client` (`quish`): `connect.rs`, `connection/`, `known_hosts/`,
  `terminal.rs`, `prompt.rs`, `forward.rs`, `cp/`, `mux/` and `config.rs`.

For wire changes, see [How it works](README.md#how-it-works): in v4 the CONNECT
request logs in and channels are streams of the session. Follow
draft-ietf-webtrans-http3 and keep the secret-path 404. Incompatible changes bump
`quish_proto::PROTOCOL`.
For proof formats, host pins or MFA, see [Client auth](README.md#client-auth).

For rootless development only (any password, no privilege separation), run
`quishd --listen 127.0.0.1:4433 --dev-insecure-user "$USER"` and in another shell
`QUISH_PASSWORD=x quish "$USER@127.0.0.1:4433" 'echo hi'`.

## Constraints

- Limit edits and actions to the requested task. Ask before destructive actions,
  expanding scope or changing sandbox permissions. Merge only with `git merge --ff-only`.
- Add dependencies via `cargo add`, never by editing manifest versions by hand.
- Keep `unsafe_code = "deny"` across the workspace. The only exception is
  `RegisteredFd` in `registered_fd.rs`: Tokio offers no safe way to register a
  descriptor. Never add another. Use
  `pam-client` for PAM, safe re-exec instead of `fork`, and safe `OwnedFd`
  receipt for `SCM_RIGHTS` in `ipc.rs`.
- Preserve [privilege separation](README.md#privilege-separation). Only the monitor
  owns the host private key, auth verdicts and `conn_id → AuthedUser` map. Proxy
  TLS signatures over the dedicated signing channel. Never trust a worker-supplied
  username at spawn. Drop groups/GID/UID to the authenticated user before session
  commands or file operations. Keep PAM sessions open until logout.
- Keep untrusted parsing in the worker after chroot, privilege drop, `no_new_privs`
  and seccomp. Review new worker syscalls against `WORKER_SYSCALLS` in `privdrop.rs`;
  do not bypass the sandbox to make a check pass.
- Centralize anti-enumeration and user policy in the auth registry. Backends return
  verdicts, not responses. Keep failures indistinguishable (same 401, connection
  stays open). Apply the same delay floor to failures and challenges. Challenges
  are connection-bound and single-use.
- Never `select!` over a non-cancel-safe frame read. Use a dedicated reader task
  feeding an mpsc channel.

## Done when

- For Rust changes, `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`
  and `cargo test -p <affected-crate>` pass. Report checks run and any gaps.
- For privilege separation, real PAM or PTY e2e, use Podman, not Docker:
  `bash dist/test/run-privsep-e2e.sh`. For local PAM builds on this host set
  `LIBCLANG_PATH=~/.local/libclang` and
  `BINDGEN_EXTRA_CLANG_ARGS=-I/usr/lib/gcc/x86_64-linux-gnu/15/include`.
- For hardening or release, follow [Release measurements](README.md#release-measurements)
  for workspace tests, all-feature linting, nightly `udeps`, `cargo outdated`,
  `cargo audit` and `cargo deny check`.

If blocked, change your approach within the task scope and continue. If no in-scope
route remains, report the blocker and ask before substituting a different result.
