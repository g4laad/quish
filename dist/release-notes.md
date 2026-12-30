## Changes since 0.5.0

This version works with 0.3.0 to 0.5.0, so clients and servers can be upgraded in any order. Upgrading a package does not restart `quishd`. Before you restart it, run `quishd --config /etc/quish/server.toml --check-config`. If you edited `server.toml`, the Debian package asks which version to keep: keep yours, the new one only adds a commented example.

Check these before upgrading:

- **OIDC: remove `user_claim` from `[oidc]`, or `quishd` does not start.** This would block key and password logins too. The setting has done nothing since 0.5.0, but whoever still has it may believe that it decides who logs in. `[oidc.users]` does.
- **Fedora: import the key for the RPMs once.** They are signed now, because current versions of Fedora refuse packages without a signature. See **Build → Verify a download** in the README.
- **`quish cp` now exits with 1 whenever a copy fails.** Until now, some failures passed on a number from the server. Scripts that check for other numbers need a change.
- **`~.` at the start of a line now disconnects**, if the input is a terminal. Type `~~` to send one `~`. `quish -e none` or `escape = "none"` in the configuration turns this off.
- **Client: end shared logins with `quish control stop` before upgrading.** The new version does not find those of an older one and starts its own.

New:

- **Jump hosts:** `quish -J bastion alice@web.internal` reaches a server that only another server can reach, and `quish cp -J` copies the same way. The connection is encrypted up to the target, so the server in between sees neither content nor credentials. It is off by default: list the targets as `allow_jump_to` in the `server.toml` of the server in between. Only that one and the client need this version. See **Jump hosts** in the README.
- **Leave a frozen session with `~.`**, as in OpenSSH. `~?` lists the other sequences.
- **`quish cp` says why a copy failed**, for example that the disk is full or permission is missing. The server needs this version too.
- **Folder copies are much faster on slow connections**, because eight files are copied at a time. 240 small files at a delay of 40 ms took 1.8 s instead of 11.6 s. This works with older servers.
- **Packages and programs for ARM64**, for example for a Raspberry Pi with a 64-bit system or for cloud servers with ARM processors.

## Changes since 0.4.2

This version works with 0.3.0 to 0.4.2, so clients and servers can be upgraded in any order. Upgrading a package does not restart `quishd`.

**Keep a second way into the server**, such as a console, until a fresh login works for each kind of account. Before you restart `quishd`, run `quishd --config /etc/quish/server.toml --check-config`. It reports what would stop the new version from starting. The packages also run it during an upgrade.

Check these before upgrading:

- **OIDC: `quishd` does not start with `[oidc]` but without `[oidc.users]`.** This would block key and password logins too. Add the table that maps each token's `sub` to a local account, as announced in 0.4.2. `user_claim` no longer does anything; remove it, because 0.6.0 will refuse it.
- **The PAM policy now follows your system's rules**, as `sshd` does, so who can log in may change. For example, `pam_faillock`, SSSD and extra account rules now apply. If you edited `/etc/pam.d/quish`, the upgrade keeps your file: compare it with the new one and update it by hand. Otherwise, restart `quishd` soon after the upgrade: until then, the old version already uses the new policy, and the time it takes to refuse a password shows more than it should. See **Deployment → PAM policy** in the README.
- **Password logins with a one-time code now wait 4 seconds before the question**, and a refused password takes as long. Otherwise, the time would show whether the password was right, because the systems' own rules delay wrong ones.
- **Background jobs survive a restart of `quishd`** with the new PAM policy, because each shell and command gets a systemd session of its own. Until now a restart ended them. To end them too, use `loginctl terminate-user`.
- **Client: end shared logins with `quish control stop` before upgrading.** The new version does not find those of an older one and starts its own.
- **Client: `quish keygen` asks for a passphrase** if it has a terminal. Pass `--no-passphrase` in scripts that run in one.

New:

- **Keys can have a passphrase.** `quish keygen` offers one, and `-i` asks for it. Files are encrypted as OpenSSH does it.
- **SSH agents work.** `quish` signs with the agent's key if `-i` or the configuration names an encrypted key or a `.pub` file that it holds. It never tries the agent's other keys. The default key type needs an agent that supports `ssh-mldsa44-ed25519`; OpenSSH 10.2 does not.
- **`quish -t host sudo …` gives a command a terminal**, for programs that ask for a password or fill the screen. The server needs this version too.
- **More room for many users behind one address.** The limit of 32 connections per address now counts only those without a login. New settings in `server.toml` change this and three related limits: `max_pending_per_source`, `max_pending_per_site`, `max_pending` and `max_connections_per_user`. One IPv6 site can no longer use up every place for new connections.

Fixes:

- **A faulty PAM module no longer endangers the whole server.** Login modules now run in a process of their own. One that crashes refuses its own login instead of ending every session, and one that hangs is stopped after 25 seconds.
- **Wrong passwords no longer hold up logins with keys.** They have separate limits.

## Changes since 0.4.1

This version works with 0.3.0 to 0.4.1, so clients and servers can be upgraded in any order. Upgrading the Debian package does not restart `quishd`: run `systemctl restart quishd` to get the server's fixes, which ends every session.

Check these before upgrading:

- **OIDC: say who may log in as whom.** Until now the server trusted the user name from the identity provider, which people can often change themselves. Add an `[oidc.users]` table that maps each token's `sub` to a local account. **0.5.0 will not start with `[oidc]` but without this table**, which would block key and password logins too. Until then, `quishd` warns at startup. See **Client auth → OIDC bearer** in the README. Version 0.4.1 refuses to start with the table, so remove it before going back.
- **OIDC: root needs an entry in that table.** Without it, tokens no longer log in to any account with UID 0.
- **Client: forwards in services and cron jobs need `-N`.** `quish -L … host` without `-N` stayed open there only because its shell hung. It now ends as soon as its input does.
- **Client: `-i` now wins over `QUISH_OIDC_TOKEN`.** The token was sent even if you named a key, and whoever receives it can reuse it. Remove `-i` from scripts that should use the token. The token still wins over an `identity` in the configuration.

Other fixes:

- **Client: `echo uptime | quish host` runs the input and ends.** It used to hang. A shell whose input is not a terminal no longer gets one, so there is no prompt or echo. Accounts with `rbash` must pass the command as an argument instead.
- **A stalled LDAP or SSSD server no longer blocks everyone.** Looking up one account could stop all logins, signals and exits. A lookup now fails after 10 seconds, and only for the account concerned. It no longer keeps `quishd` from stopping either.
- **The README no longer suggests that certificates from public CAs work.** They need an intermediate certificate, which `quishd` cannot send yet. Pin the certificate instead.

## Changes since 0.4.0

This version works with 0.3.0 to 0.4.0, so clients and servers can be upgraded in any order.

- **Upgrading the server's Debian package no longer ends sessions.** It used to restart `quishd`, which could even interrupt the upgrade itself. The previous version now keeps running until you run `systemctl restart quishd`, which still ends every session. Do that to get the fixes below.
- **Running out of memory no longer stops the server for everyone.** When the kernel killed any user's process for lack of memory, systemd stopped `quishd` and all sessions.
- **Users can no longer write their own text into the server's log.** A path or forward address could imitate a failed login from another address, and so get that address banned. The log no longer names refused forward addresses or gives the reason for a failed file copy. If you ban addresses based on the log, also read only root's lines, as in `journalctl -u quishd _UID=0`: users can still write to the same journal by other means.
- **Dev mode is no longer reachable from other machines by default.** `--dev-insecure-user` accepts any password, so it now listens on `127.0.0.1` unless you set an address, and refuses to run as root.
- **The client's Debian package is now called `quish-client`**, like the RPM. It was `quish`. Installing the new package removes the old one; the command is still `quish`. Update scripts that install or check for the `quish` package.

## Changes since 0.3.1

This version works with 0.3.0 and 0.3.1, so clients and servers can be upgraded in any order.

- **`quish cp` now downloads folders**: `quish cp user@host:project ./backup/`. Both the client and the server need this version. A shared login that an older client started cannot do it either: end it with `quish control stop` first. Symlinks are skipped, and an existing folder of the same name is merged, replacing files in it.
- **The server now logs who logs in.** By default it records the account, source address and method of each login, refused logins, and the start and end of each shell and command, but never the command itself. If you set `RUST_LOG` for `quishd`, include `quish_auth=info`, or most of these records are missing. To ban addresses that keep failing, see **Hardening → Login records** in the README. These logs contain account names and addresses, so check who can read them and how long you keep them.
- **Some hand-made one-time code secrets no longer work.** The server now refuses TOTP secrets that are not valid base32, and with them the login; older versions ignored the extra bits. Secrets from `quish totp generate` are fine, as is any whose length is a multiple of 8 characters. Replace others before upgrading, and keep a recovery login open until a fresh login works.
- **Many clients can connect at the same moment without delays.** Their packets no longer overflow the server's receive buffer, which made some wait one to three seconds.
- **Building from source needs Rust 1.95 or newer.**
- **Shell completions.** The packages install them for bash, zsh and fish. Otherwise, run `quish completions <shell>`.
- **Downloads can be verified.** Each release now has a `SHA256SUMS` file and a signed record of the workflow run that produced it. See **Build → Verify a download** in the README.
- **Licences are included.** The packages contain the MIT and Apache-2.0 texts and the licences of the libraries they include. The standalone programs have them as separate files.
- **Report vulnerabilities privately**, as described in `SECURITY.md`.

## Changes since 0.3.0

- **The server no longer keeps finished connections until its idle timeout.** This happened when an upload failed early or a command did not read all its input. Those connections counted towards the limit for the client's address. Upgrade the clients to fix it.

Everything below applies when you come from 0.2.0 or older.

## Coordinated QUIC upgrade required

Upgrade clients and servers together. Both endpoints must speak application protocol v4, which carries each login and its channels in one standard WebTransport session. Protocol v3 and older peers are incompatible: an older client reports that the server rejected its protocol version, and a new client says that the server may run an older version. End shared logins of the old client first with `quish control stop`; the new client cannot manage them. Classical-only peers fail during TLS setup before login. There is no downgrade, resumption or 0-RTT. This is **hybrid X25519MLKEM768 key exchange with classical host authentication**, not end-to-end post-quantum authentication.

- Preserve the existing DER certificate, private key and SHA-256 pins. Production requires both files. Only on a new installation, provision with `sudo quishd --provision-host-key /var/lib/quishd/host_key.der` in a root-owned 0700 directory and independently verify the digest before `quish known-hosts add`. New hosts use P-384.
- Canary matched peers on a restricted endpoint. `RUST_LOG=quish=debug` reports host signature and connection timing/bytes. Treat transport failures separately from login failures. Do not disable seccomp.
- Upgrade verifiers before generating new identities. `quish keygen` now defaults to `ssh-mldsa44-ed25519`. Test each user and job on a fresh connection before enforcing composite or MFA policy. Rotate hosts separately. No older endpoint may bypass active minima.
- Keep an independently tested management login. Roll back only to policy-compatible binaries and only restore an uncompromised, still-authorized pair during overlap. Otherwise repair through management access. Never erase pins or reauthorize revoked keys.

## Check before upgrading

Keep a second way in, such as a console, and test a fresh login, shell and `quish cp` for each kind of account.

- **The packaged service now reads `/etc/quish/server.toml`.** It used to ignore the file, so settings such as `deny_users`, `pubkey_totp` or `allow_forward` had no effect. Any edits you made there take effect on the next restart. Review them first: check that `listen` and `host_key` are set, and that users are enrolled before MFA is required. An invalid or missing file stops the service from starting. A drop-in that replaces `ExecStart` still wins; move its flags into the file.
- **PAM now decides every login, including keys and OIDC tokens.** An expired account, or one that must change its password, is refused. Origin rules such as `pam_access` now see the client address. Builds without PAM still do not check account expiry.
- **A failed PAM session now refuses the shell or command.** It used to start with only a warning, so limits such as `maxlogins` were not enforced. If a required session module fails on your host today, shells and commands will stop working until you fix `/etc/pam.d/quish`. File copies and forwards open no PAM session.
- **`authorized_keys` that others can write to is now ignored**, as in OpenSSH. The user or root must own the file and every directory up to the home, with no group or other write access. Systems with a default umask of 002 often create these group-writable. Before upgrading, run `chmod go-w ~ ~/.config ~/.config/quish ~/.config/quish/authorized_keys` as each affected user.
- **`deny_users` now matches the user ID.** Every login name that shares a denied user's UID is refused too.

- **Empty passwords are always refused**, even if `/etc/pam.d/quish` allows them with `nullok`. Set a password or use a key for such accounts.
- **Repeated wrong one-time codes now pause an account.** The fifth in a row after a correct password or key refuses further codes for 30 seconds, doubling to at most 15 minutes. Check unattended jobs that set `QUISH_TOTP`.
- **Accounts without a working shell are refused**, as in OpenSSH. A login shell that is missing or not executable blocks the login. One that runs no commands, such as `/usr/sbin/nologin`, now also blocks `quish cp`, but not port forwards.
- **Builds without PAM now refuse locked accounts**, whose password in `/etc/shadow` starts with `!`. `useradd` creates accounts like this, and many systems ship root like this. For each account that only uses keys, run `usermod -p '*' USER` before upgrading.
- **Only root can log in while `/etc/nologin` exists**, if the PAM policy contains `account required pam_nologin.so`. The shipped policy now does. Package upgrades may keep your existing `/etc/pam.d/quish`, so add the line there.
- **Background jobs now survive when their shell or command exits**, as in OpenSSH. They still end if the connection is lost. Check scripts that relied on the server to clean up.
- **Client: `-L` and `-R` now also open a shell or run the command**, as in OpenSSH. They used to replace it, so `quish prod uptime` never ran `uptime` if the host had a configured forward. Add `-N` to scripts and services that only forward ports.
- **Client: signals now have their usual exit codes.** Commands, copies and `-N` forwards end with 143 after SIGTERM and 129 after SIGHUP, once the connection is closed and partial downloads are removed.

The server log gives the reason for each PAM or `authorized_keys` refusal; clients see only a generic failure.

See **Deployment → Cryptography rollout** in the tagged README for inventory, measurements, recovery and retirement gates.
