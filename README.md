# quish

An SSH-like remote shell that runs over **WebTransport** (HTTP/3). quish leans on QUIC + TLS 1.3
for transport encryption, key exchange, and stream multiplexing, and keeps a small,
privilege-separated pre-auth attack surface. It is *shaped* like the ssh3 draft
(draft-michel-ssh3-00) but uses its own wire format — no interop with the reference
ssh3 implementation. Linux only, both sides.

> Status: usable, but not yet 1.0, and new versions may break compatibility.
> Shells, commands, file copies, loopback port forwarding, shared logins, public
> keys, PAM passwords and TOTP work; OIDC is experimental. Not yet audited; run
> it behind something you trust.

## How it works

**Upgrade client and server together.** TLS 1.3 requires hybrid `X25519MLKEM768`
key exchange. Classical-only peers fail at transport setup, before login; there
is no fallback, session resumption or 0-RTT. Keep the existing host key, DER
certificate and SHA-256 pins. This is **hybrid key exchange with classical
host authentication**; application protocol v4 requires a matching peer. Only ECDSA
P-256/SHA-256 and P-384/SHA-384 are offered for TLS `CertificateVerify`.
Web PKI separately verifies the certificate path and hostname, but
[does not work with public CAs yet](#server-trust-and-rotation). A pinned
certificate instead relies on its independently verified digest.
[ML-DSA in TLS](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/) is
still a draft and is tested only, not enabled by composite user keys.

Use `RUST_LOG=quish=debug` on the client to see the verified host signature
scheme and required key exchange after connection. Quinn does not expose the
negotiated group in its normal handshake metadata.
`handshake_us`, `udp_tx_bytes` and `udp_rx_bytes` are client-side observations
at Quinn connection completion, before HTTP/3. They include retransmissions.
Pre-pin before measuring: approving a new host takes a second connection. The daemon
[logs every login](#login-records) with its method. `RUST_LOG=quishd=debug,quish_auth=debug`
adds details such as `totp_digest`, which alone does not establish that account policy
allowed a login.

Each connection carries one **WebTransport session** on a configurable secret path
(default `/quish`; other paths return 404). The CONNECT request for the session is
also the login: it offers the application protocol `quish/4` in
`WT-Available-Protocols` and has an `Authorization` header (password, channel-bound
public-key proof or OIDC token). The server refuses it with a status code, such as
401 for a failed login or a challenge round and 426 for another protocol version,
or accepts it with 200. Each shell, command, file or forward then is a bidirectional
stream of the session, without credentials or a further round trip. Streams carry
length-prefixed postcard frames (64 KiB cap). A stream that ends early has a reset
code that says why, for example an expired login.

#### Capabilities

A server lists its optional features in the answer to a successful login, never in a
refusal:

```http
quish-capabilities: exec-terminal,copy-errors,jump
```

| Name | Since | Meaning |
| --- | --- | --- |
| `exec-terminal` | 0.5.0 | Commands can have a terminal (`-t`) |
| `copy-errors` | 0.6.0 | A failed file operation ends with a number that says why |
| `jump` | 0.6.0 | The server can be a [jump host](#jump-hosts). Whether its settings allow it is a separate question |

The names are lowercase and separated by commas, at most 1 KiB altogether. A client
ignores names that it does not know. Without the header, as from every server before
0.5.0, there are none. The client checks for a feature before it opens a channel
that needs it, and otherwise says which server version has it. It never tries and
guesses, because an older server only drops a request that it does not know.

A new name may only add something and describes what the server can do, not which
settings are on. A change that breaks older peers needs a new protocol version
instead.

#### Conformance

`quish-webtransport` implements
[draft-ietf-webtrans-http3-17](https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17),
the latest version of the future standard, and announces drafts 02 to 16 as well,
which use the same streams. It leaves out what a dedicated connection does not need:

- One session per connection, so there is no WebTransport flow control. A second
  session is reset with `H3_REQUEST_REJECTED`.
- Datagrams, unidirectional streams and streams opened by the server are negotiated
  as required, but never used. Incoming ones are dropped or refused.
- **`RESET_STREAM_AT` is missing**, because Quinn does not support it. The drafts
  since 15 require it, so a strict peer of another implementation may refuse to
  connect. Between two quish endpoints it makes no difference.

Web pages cannot log in: the server answers every request that has an `Origin`
header, as all browsers send, with 403. Otherwise a malicious page could use a
visitor's browser to try passwords.

The server accepts new channels for one hour from login by default. Set
`admission_lifetime_secs` in server TOML or `--admission-lifetime-secs` to a
positive number of seconds. Verified OIDC token expiry can shorten this window;
keep-alives cannot extend it. Existing channels finish normally, then the
connection closes. A recursive copy or forward that needs another channel
after expiry can fail (`login expired`). Nothing is replayed: start
a fresh invocation to log in again. A connection survives a network outage of
up to two minutes, and a change of the client's address, for example from Wi-Fi to
mobile data.

If a host name has several addresses, the client tries them in order until a
server answers, for at most 30 seconds altogether. It never tries another address
after a server showed a certificate that is not trusted.

For remote commands without a terminal, Ctrl-C and Ctrl-\\ still forward SIGINT and
SIGQUIT after piped input ends. If a signal cannot be sent, the client disconnects
instead, which ends the remote command, and exits with 130 or 131. This happens when
input that the command does not read holds the signal up for about one second.
Remote output stays on stdout and stderr. A nonzero remote exit also prints
its status on stderr and returns that code. Client errors return 1, and
Ctrl-C while connecting or at a prompt returns 130. SIGHUP and SIGTERM end the
remote command, close the connection and return 129 and 143, or 1 for a shell.
A signal ignored at the start, as with `nohup`, stays ignored.

Jobs left running in the background survive when their shell or command exits
normally, as with OpenSSH. Unlike `ssh`, `quish` does not wait for jobs that still
hold a command's output, and a job that writes there afterwards fails, so redirect
it: `quish user@host 'nohup job >job.log 2>&1 &'`.

If the connection is lost or closed first, the server **ends every job of that
session, including those started with `nohup`**. To protect a job from this, start it
with `setsid`, or use `tmux` or a systemd user service. Restarting `quishd` ends every
shell and command too, but not jobs that they left behind earlier: with the
[packaged PAM policy](#pam-policy), each shell and command has a systemd session of
its own. Without `pam_systemd`, a restart of the service also ends those jobs.

### Privilege separation

`quishd` starts as root and **re-execs** an unprivileged worker (`std::process`
fork+exec — `nix::fork` is `unsafe`, which the workspace forbids):

- **worker** — binds UDP, then `chroot`s, `setuid`s to `quish`, and sets
  `no_new_privs`. Runs all QUIC, TLS, WebTransport and other untrusted parsing. Never holds the
  host key; asks the monitor to authenticate and to spawn sessions.
- **monitor** (root) — owns the host private key (signs TLS handshakes on the
  worker's behalf, so the key never enters the worker), the auth registry (PAM +
  pubkey), and session spawning (setuids each session to its authenticated user).
  A login is bound to the account's numeric UID. If the name disappears or
  resolves to another UID, new sessions and file operations require a fresh login.
- **login check** (root, one per login) — with `--features pam`, asks PAM about the
  password and the account, and answers the monitor with yes or no. The PAM
  **account** stack decides every login, including keys and OIDC, so an expired
  account is refused. Each shell and command checks it again. Copies and forwards on
  an existing login do not. A PAM module that crashes or hangs, for at most 25
  seconds, therefore only refuses its own login. This does not protect against a
  hostile module, which is still root.
- **login helper** (root, one per shell or command) — with `--features pam`, runs
  the PAM **session** stack (`pam_open_session`/`setcred`, held for the session and
  closed at logout) so the login integrates with the host — limits, environment,
  login records and systemd sessions; see [PAM policy](#pam-policy).
  If a required module fails (for example `maxlogins` is reached), the shell or
  command is refused, as in OpenSSH. PAM modules change the process that calls
  them, so this keeps one user's limits and audit identity away from the monitor
  and from other sessions.

Like OpenSSH, `quishd` refuses accounts whose login shell is missing or not
executable. Builds without PAM also refuse locked accounts, whose password in
`/etc/shadow` starts with `!`. **`useradd` creates accounts locked until they get a
password.** For one that only uses keys, run `usermod -p '*' USER`: it stays
without a password but is no longer locked.

The shipped PAM policy admits only root while `/etc/nologin` exists. Builds
without PAM check neither that file nor account expiry. Remove the user's
`authorized_keys` or use `deny_users` to block a login there.

A fully compromised worker still can't read the host key, forge an identity, or
`setuid`. See `AGENTS.md` for the constraints that
keep it so.

## Build

```sh
cargo build --release                       # no PAM; production supports public keys
cargo build --release --features pam -p quish-server   # + PAM (needs clang + libpam-dev)
```

Building needs Rust 1.95 or newer. x86-64 and 64-bit ARM with glibc are supported and
tested; there are packages for both.

Both binaries and their packages build AWS-LC from source. Install a C compiler,
Make and CMake (`build-essential cmake` on Debian/Ubuntu, `gcc gcc-c++ make cmake`
on Fedora). `--features pam` additionally needs `clang`/`libclang-dev` and
`libpam0g-dev` (bindgen).

### Verify a download

Releases from 0.4.0 on include `SHA256SUMS` and a signed record of the workflow run
that produced them. In the download directory:

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify quishd --repo g4laad/quish   # likewise for each package
```

The programs without a package are `quish` and `quishd` for x86-64, and `quish-aarch64`
and `quishd-aarch64` for ARM.

**The RPMs are signed** from 0.6.0 on, and current versions of Fedora refuse them until you
import the key once. Check where the key comes from first:

```sh
gh attestation verify quish-packages.asc --repo g4laad/quish
sudo rpm --import quish-packages.asc
```

## Run

**Dev mode** (single process, any password for one user — for local e2e). It listens
only on `127.0.0.1` unless you set an address, and refuses to run as root:

```sh
quishd --dev-insecure-user "$USER"
QUISH_PASSWORD=x quish "$USER@127.0.0.1:4433" 'echo hi'   # exec
quish "$USER@127.0.0.1:4433"                              # interactive shell
echo uptime | quish "$USER@127.0.0.1:4433"                # shell that reads a pipe
```

If the input is not a terminal, the shell gets none either: it runs what it reads,
without prompt or echo, and `quish` returns its status. Accounts with `rbash` cannot
do this; pass them the command as an argument.

**Give a command a terminal** with `-t` if it asks for a password or fills the screen:

```sh
quish -t user@host sudo systemctl restart nginx
quish -t user@host vim /etc/hosts
```

It works like a shell on a terminal: the command gets each key, including Ctrl-C, and
the size of your window. Its error output arrives mixed with its output, so leave `-t`
out if you save or pipe the output. `quish` never guesses that a command needs a
terminal, and `-t` without a command changes nothing.

**If a session is frozen**, for example because the network is gone, press Enter and
type `~.` to leave it. These work on every terminal session, only at the start of a line:

| Typed | Effect |
| --- | --- |
| `~.` | Disconnect. The server ends the session as after a lost connection |
| `~~` | Send one `~` |
| `~?` | Show this list |

`-e CHAR` or `escape = "CHAR"` in the [configuration](#client-configuration) picks another
character. `none` turns the sequences off, which programs that send binary data through a
terminal need, such as `rz`. With a [shared login](#sharing-a-login-linux), `~.` ends only
your session; `quish control exit HOST` ends the login too.

If the input of `quish` is not a terminal, it warns and runs the command without one.
There are no `-tt` and `-T`. The server must be version 0.5.0 or newer; with an older one,
`quish -t` fails without running the command.

**Privilege-separated** (as root; authenticates against real accounts via PAM):

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin quish
sudo mkdir -p /run/quishd
sudo install -m644 dist/pam.d/quish.deb /etc/pam.d/quish   # Fedora and relatives: quish.rpm
# New installations only. Keep both existing files on upgrade.
sudo install -d -m700 /var/lib/quishd
sudo quishd --provision-host-key /var/lib/quishd/host_key.der
sudo quishd --listen 127.0.0.1:4433 \
     --privsep-user quish --privsep-dir /run/quishd \
     --host-key /var/lib/quishd/host_key.der
```

Production **requires** an existing PKCS#8 DER private key (0400 or 0600) and
matching DER certificate (`host_key.crt` here). Keep both and their directory
root-owned, with no group or other writes. Provision before enabling the packaged
service. New pairs and ephemeral dev certificates use ECDSA P-384/SHA-384;
existing P-256/SHA-256 pairs keep their pins. Startup never creates or repairs
files. After an interrupted installation, recover the original pair from trusted
backup or provision under a different basename and authorize it separately.

Instead of flags you can use a TOML config (`quishd --config /etc/quish/server.toml`,
see `dist/server.toml`); any CLI flag overrides the file. The packaged systemd
service loads that path. Privileged ports (`<1024`) work — the worker binds while
still root, then drops privileges.

**Check your changes before a restart:**

```sh
sudo quishd --config /etc/quish/server.toml --check-config
```

This prints `configuration OK`, or the error that would stop a start, with status 1.
Warnings do not change the status. It accepts the same flags as a start, opens no
port, changes nothing and leaves a running server alone. It cannot promise that a
start works: another program may use the port, for example, and it does not try the
PAM modules.

## Client auth

- **Password** (default): prompted, or `QUISH_PASSWORD` for scripts. If typing it
  takes longer than the server waits, `quish` reconnects first and sends it only
  to the same certificate.
- **Public key**: upgrade the server first. `quish keygen` creates an OpenSSH
  `ssh-mldsa44-ed25519` identity at `~/.config/quish/id_mldsa44_ed25519` and its
  `.pub` (0600/0644, neither overwritten). `-t p384` and `-t ed25519` still
  generate `id_ecdsa_p384` and `id_ed25519`. `-i` accepts OpenSSH
  keys of all three types, [encrypted or not](#passphrases), and can use an
  [SSH agent](#ssh-agent). Append the complete printed public
  line to the server's `~user/.config/quish/authorized_keys`, not SSH's file.
  The user or root must own that file and every directory up to the home, with no
  group or other write access. Otherwise its keys are ignored and the server logs
  a warning. If needed, run
  `chmod go-w ~ ~/.config ~/.config/quish ~/.config/quish/authorized_keys`.
  Keep the old login open and the old key authorized. Verify
  `quish -i ~/.config/quish/id_mldsa44_ed25519 user@host` in a fresh
  connection. Verify independent recovery access, remove separately authorized
  classical keys and set `require_composite_users = ["user"]` in server TOML
  (or repeat `--require-composite-user USER`). Restart and test again. The
  monitor denies password (including PAM+TOTP), OIDC and standalone classical
  keys for these accounts, even if a classical key remains listed. Never
  authorize a component separately. Use the recovery channel to correct a
  failed enrollment; don't roll back to a server that ignores the minimum.
  This changes user authentication only; host authentication remains classical.

### Passphrases

**Give each key a passphrase**: anyone who copies an unencrypted key file can log in
with it. `quish keygen` asks for one twice; an empty answer means none. With
`--no-passphrase` it never asks. Without a terminal it writes an unencrypted key and
says so on stderr.

Files are encrypted as OpenSSH does it, with AES-256-CTR and bcrypt. To add, change or
remove a passphrase, use `ssh-keygen -p -f ~/.config/quish/id_ed25519`. This needs an
OpenSSH that supports the key type, and OpenSSH 10.2 does not support the default
`ssh-mldsa44-ed25519`.

When a key is encrypted and no [SSH agent](#ssh-agent) holds it, `quish` asks for its
passphrase at each login, up to three times. Without a terminal the login fails, and no
environment variable can supply the passphrase. A
[shared login](#sharing-a-login-linux) asks only once: the process behind it gets a
proof for its one connection, never the key or passphrase.

### SSH agent

With an SSH agent you type the passphrase once, not at each login:

```sh
ssh-add ~/.config/quish/id_ed25519
quish -i ~/.config/quish/id_ed25519 user@host
```

`quish` uses the agent of `SSH_AUTH_SOCK`, and only for the key named by `-i` or
`identity`. A running agent alone changes nothing, and its other keys are never tried.

| The named file is | What happens |
| --- | --- |
| An unencrypted private key | It is used directly, without the agent |
| An encrypted private key | The agent signs if it holds the key. Otherwise `quish` asks for the passphrase |
| A public key (`.pub`) | The agent must hold the key, or the login fails. The private key can stay on another computer |

If the agent refuses to sign, for example because you declined a key added with
`ssh-add -c`, the login fails without asking for the passphrase. If you take longer than
20 seconds to confirm, `quish` reconnects, and the agent asks once more.

**The default key type needs an agent that supports `ssh-mldsa44-ed25519`.** The one of
OpenSSH 10.2 does not. If yours does not either, create a key with
`quish keygen -t p384` or `-t ed25519`, or type the passphrase.

An agent protects the key from being copied, not from being used: while it is unlocked,
every process that can reach its socket can log in with it. `ssh-add -c` asks before each
use, and `ssh-add -t 1h` forgets the key after an hour. With a shared login, only the
`quish` that starts it talks to the agent.

### User proof format

`Authorization: Bearer qpk~` followed immediately by padded RFC 4648 standard
Base64 of `body || signature`. The `qpk~` prefix takes precedence over JWT
routing, even on malformed input. Older servers reject it: no dots, and `~`
is outside the legacy Ed25519 postcard token's Base64 alphabet. Existing
Ed25519 credentials are unchanged.

- `body` = `01 01` (hex: proof version 1, algorithm 1 = `ecdsa-sha2-nistp384`)
  || one unsigned byte username length || 1–255 UTF-8 bytes without NUL
  || uncompressed SEC1 public point (`04 || X || Y`, 48-byte big-endian
  coordinates) || unsigned 64-bit big-endian Unix seconds (±600 s).
- Sign `ASCII("quish-user-proof") || 00 || body || exporter` with ECDSA/SHA-384.
  The exporter is 32 bytes, TLS label `quish channel binding`, empty context.
  `signature` = `r || s`, each unsigned 48-byte big-endian, not DER. No
  trailing bytes. Maximum decoded length 459 bytes.
- [Test-only OpenSSH key](quish-auth/tests/fixtures/p384),
  [public line](quish-auth/tests/fixtures/p384.pub) and
  [Bearer value](quish-auth/tests/fixtures/p384.proof): `alice`, Unix
  `1700000000`, exporter bytes `00` through `1f` in order. Generated with
  `ssh-keygen` and Python cryptography deterministic ECDSA (RFC 6979).
  Never authorize this published key.
- `01 02` selects `ssh-mldsa44-ed25519` with the same username, time and
  signed input, replacing the point with the 1,344-byte composite public key
  and the signature with the 2,484-byte composite signature from
  [draft-ietf-sshm-composite-sigs-01](https://www.ietf.org/archive/id/draft-ietf-sshm-composite-sigs-01.html).
  Both components must verify for one authorized identity. No SSH string
  lengths or nested algorithm names. The [OpenSSH 10.6p1](https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-10.6p1.tar.gz)
  `regress/unittests/sshsig/testdata` key and public line are public test
  material only. The [composite proof](quish-auth/tests/fixtures/mldsa44-ed25519.proof)
  uses the same `alice`, time and exporter as above. OpenSSH `sshkey_sign`
  signed the input directly; the signature is the inner SSH signature string.
- Maximum composite proof: 4,094 decoded bytes, 5,471 bytes including `Bearer qpk~`
  and padding. The HEADERS frame of a login may carry 8,192 bytes, including
  all other fields. The serialized monitor request
  and the entire `authorized_keys` file each have independent 64 KiB limits;
  an oversized file authorizes nothing. `ssh-mldsa87-p384` is not accepted:
  its maximum inline Authorization value alone would take 10,267 bytes, and
  OpenSSH 10.6p1 lacks that key type. The [upstream implementation](https://github.com/openssh/openssh-portable/tree/3faca290fadf9c97955f0ee9db693e290a168617)
  uses a 2,693-byte public value and up to 4,733 signature bytes including
  both ECDSA integers. Even a one-byte username exceeds the header budget.

For comparison, upstream `sshkey_sign` / `sshkey_verify` averaged 938 / 229 µs
for ML-DSA-44/Ed25519 and 1,695 / 702 µs for ML-DSA-87/P-384 on an i5-13500
with OpenSSL 3.5.5. These are isolated OpenSSH costs, not Quish login times:
100 serial operations per profile after one warm-up, 1,659 / 3,008-byte
messages respectively, with keys generated and public blobs parsed before
timing. Reassess interoperability and measure full logins before enabling a
larger profile; do not raise the header limit.

### Server trust and rotation

An explicit `~/.config/quish/known_hosts` pin overrides Web PKI, even for a
publicly valid replacement. Without a pin, Web PKI or interactive first-use
approval is required. Take your time to verify the fingerprint: `quish` asks
between two connections, and the second accepts only the approved certificate.
With a shared login, all prompts together must be answered within two minutes.

**Certificates from public CAs do not work yet.** These CAs sign with an
intermediate certificate, which the server must send along, but `quishd` loads and
sends only its own, as DER. Clients therefore cannot verify it through Web PKI, which
needs a certificate signed directly by a root they trust. Pin the certificate instead.

For automation, pre-pin the exact resolved `host:port` (bracket IPv6). Obtain
the 64-character SHA-256 digest from provisioning output or
`sha256sum host_key.crt` over an **independent authenticated channel**.
It covers the entire DER certificate: reissuing with the same key changes it.
Use the hostname after config alias expansion. Existing `host:port digest`
entries remain valid. Keep the file and its directory non-writable by group
and others; avoid symlinks and duplicate entries. Upgrade clients before rotation.

```sh
quish known-hosts add example.org:4433 "$OLD"
```

For a planned rotation, provision a separate pair (e.g. `next.der` and
`next.crt`), independently verify its digest as `NEW`, then on each client:

```sh
quish known-hosts list
quish known-hosts rotate example.org:4433 "$OLD" "$NEW" --window-secs 3600 --minimum p384
# Switch the server's --host-key to next.der and restart.
quish user@example.org:4433 true
quish known-hosts retire example.org:4433 "$OLD" "$NEW"
```

Use `--minimum p384` on `add` or `rotate` only after independently confirming
the new identity uses P-384. `known-hosts list` marks that digest `p384:`;
pass the bare digest to commands. Unmarked pins allow either classical curve.
The old pin keeps its own minimum during overlap. Rotations inherit the current
minimum unless raised, and retirement preserves the replacement's minimum.
Neither a valid Web PKI path nor a reconnect can override it.

The overlap is 1–604800 seconds. Only the new pin works after the deadline;
retirement requires a successful fresh login with it. `known-hosts list` shows
the old and new pins, start (Unix nanoseconds), expiry (Unix seconds), and
`pending` or `verified` login status. Roll back only to a
still-trusted, uncompromised pair during overlap. To undo a rotation, such as one
with a mistyped digest, run `quish known-hosts cancel example.org:4433 "$OLD" "$NEW"`
with both digests from the list before the old pin expires. Only that pin then
remains, and you can start again. On unexpected changes, stop
and verify the deployment through the management channel. Never clear trust to
accept a replacement. User keys and account policy are independent of rotation.

### Two-factor (TOTP)

quish can require a second factor — a time-based one-time code (TOTP, RFC 6238,
the standard authenticator-app scheme) — after a password or public key. The login becomes a
two-round HTTP exchange: the first CONNECT returns `401` carrying an opaque,
per-connection challenge; the client collects the code and answers on a second
CONNECT. The client prompts for the code interactively, or reads it from
`QUISH_TOTP` for scripted runs (like `QUISH_PASSWORD` for the first factor):

```sh
QUISH_PASSWORD=… QUISH_TOTP=123456 quish user@host 'echo hi'
```

Before enforcement, **test an independent recovery login** (for example a
management console). Keep it open until a fresh Quish session works for each
affected account. Never clear a host pin or weaken a composite requirement to
recover access.

1. Run `quish totp generate <user> <host>` for SHA-1 or add `--algorithm sha256`
   for an app that supports it. Scan the QR code and compare the current code.
   Keep the URI, QR and secret private.
2. Install the complete `secret:` value (not the label) in the server user's
   `~/.config/quish/totp`, mode 0600. Bare Base32 always means SHA-1. Tagged
   `sha1:BASE32` and `sha256:BASE32` select the digest explicitly. Re-enroll
   rather than relabel an old secret. Missing or invalid enrollment denies login.
3. Enable `pubkey_totp = true` (`--pubkey-totp`) for **all** public keys, with
   or without PAM. Remove `[oidc]` first. The independent `totp = true`
   (`--totp`) still protects only passwords and requires a PAM build. Set both
   when both paths must require MFA. In dev mode use `--dev-insecure-totp-secret`
   for passwords and add `--pubkey-totp` for keys.
4. Verify a fresh login before closing recovery access. Challenges expire after
   60 seconds and are single-use. The monitor rejects reuse of an accepted time
   step for the same enrollment across login names, methods and connections.
   Wait for a new code for another login. To recover, replace the enrollment via the trusted
   console and test again. TOTP replaces neither host verification nor a
   post-quantum signature.

**Wrong codes slow an account down.** From the fifth wrong code in a row after a
correct password or key, all of that account's one-time codes are refused for 30
seconds, doubling with each further wrong code to at most 15 minutes. The client
sees the usual generic failure. The server logs a warning: someone may have the
password or key. A successful login clears the count, as does replacing the
enrollment, restarting the server, or a day without wrong codes. Attempts without
the correct first factor never count, so strangers cannot lock anyone out.

**Anti-enumeration is preserved.** Every login reaching the second-factor backend
gets an identical challenge — a bogus username is challenged exactly like a real
one — and only the *terminal* verdict differs. A wrong second factor, a wrong
password, and a nonexistent user all end in the same generic `401`, padded to the
same constant-time floor (the floor covers both the challenge round and the
terminal denial), so an attacker cannot tell which — if any — account exists. **After
a password, the question for the code takes 4 seconds**, because PAM itself may delay
a wrong one by more than two.

### OIDC bearer (experimental)

quish can accept a short-lived OIDC **bearer token** (a compact JWT) in place of a
password or key. The client sends it from the `QUISH_OIDC_TOKEN` environment
variable; a `Bearer` value containing a `.` is discriminated as a JWT and routed
to the OIDC backend (dotless bearers stay pubkey tokens, so this never disturbs
key logins):

```sh
QUISH_OIDC_TOKEN="$(get-my-id-token)" quish user@host 'echo hi'
```

The token goes to every server you connect to while the variable is set, unless you
name a key with `-i`: the flag wins over the token, the token over an `identity` in
the configuration, and that over a password. A refused login never tries the next one.

The server validates the token against an operator-provisioned **static JWKS
file** — there is deliberately no network I/O; the monitor never fetches keys or
reaches an IdP. Configure it with an `[oidc]` table (config-file only this slice;
no CLI flags):

```toml
[oidc]
algorithm = "EdDSA"                     # only supported profile (default)
issuer = "https://issuer.example"        # required `iss` claim value
audience = "quish"                       # required `aud` claim value
jwks_file = "/etc/quish/jwks.json"       # static JWKS, re-read every attempt
# max_token_age_secs = 300               # reject tokens older than this by `iat`

[oidc.users]                             # `sub` claim = local account
"auth0|5f7c8ec7c33c6c004bbafe82" = "alice"
```

`[oidc.users]` is required and decides which account a validated token logs in to,
root included. Tokens with any other `sub` are refused. Several entries may name the
same account. The `sub` must match exactly; to see yours:

```sh
jq -Rr 'split(".")[1] | gsub("-";"+") | gsub("_";"/") | @base64d | fromjson | .sub' <<<"$QUISH_OIDC_TOKEN"
```

**`quishd` does not start with `[oidc]` but without this table.** Earlier versions
could take the account from a name in the token instead, which many identity providers
let people change. The setting for that name, `user_claim`, no longer exists, and
`quishd` does not start with it.

Every failure — bad signature, wrong `iss`/`aud`, expired, stale `iat`, unknown
user — returns the same generic, constant-time-floored `401` as any other bad
credential.

No issuer or verification key ships enabled. Inventory the single configured
issuer, audience, account map and every pinned JWKS `kid` and public `x`
against the issuer's trusted records before enabling it. Only public OKP
Ed25519 keys are supported; if present, `alg`, `use` and `key_ops` must be
`EdDSA`, `sig` and `["verify"]`. Use unique key IDs during rotation, test the
new key, then remove the retired one. A token without `kid` requires a single
pin. Startup validates the file; invalid replacements fail closed. Tokens need
`iat` and `exp`. Unsupported critical JWT header extensions are rejected.
Remove `[oidc]` where bearer authentication is insufficient.
It cannot meet `require_composite_users` or coexist with `pubkey_totp`.

**Replay caveat:** an OIDC token is not channel-bound; keep lifetimes short. A
captured token is replayable until it expires, so mint narrow, short-lived tokens
and prefer a small `max_token_age_secs`. The account map keeps the rest of an IdP
tenant out.

### Root logins

Root is a first-class login: shell, exec, upload, download, and both auth
methods work for `root@host` (covered by the privsep e2e suite). Note that most
distros ship the root *password* locked (`root:!` in `/etc/shadow`), which
makes password auth fail for root — an environment policy, not a quish
restriction. For root logins prefer pubkey auth: put the public key in
`/root/.config/quish/authorized_keys`. OIDC logs in as root only through an
[account map](#oidc-bearer-experimental). In a build
without PAM, a locked root account cannot use keys either: run
`usermod -p '*' root` to unlock it without setting a password.

## Client configuration

An optional `~/.config/quish/config.toml` gives the flags-only CLI an
`ssh_config`-style equivalent: a `[defaults]` table and per-alias
`[hosts.<alias>]` blocks, so `quish prod` and `quish cp prod:file .` resolve
the same host. Set `QUISH_CONFIG` to point elsewhere. A missing file is fine; a
malformed file (or an unknown key) fails loud, naming the file.

```toml
[defaults]
identity = "~/.config/quish/id_mldsa44_ed25519"   # optional; tilde-expanded
escape = "~"                    # optional; or "none", see "Run"

[hosts.prod]                    # "prod" is the alias used on the CLI
host = "prod.example.com"       # required in every [hosts.*] block
port = 4433                     # optional
user = "alice"                  # optional
path = "/quish"                 # optional secret path
identity = "~/.config/quish/id_prod"      # optional; overrides [defaults]
jump = "bastion"                # optional; a jump host, see "Jump hosts"
local_forward = ["5432:127.0.0.1:5432"]   # optional; same syntax as -L
remote_forward = []                        # optional; same syntax as -R
```

Precedence: CLI flags beat the host block, which beats `[defaults]`, which
beats the built-in default; forwards append (the block's `-L`/`-R` lists plus
any given on the CLI both apply). The default user is `$USER`, or the local
account that runs `quish` if that is not set.

### Shell completions

The `.deb` and `.rpm` packages from 0.4.0 on install completions for bash, zsh and
fish. Without a package, write the script to a place that your shell reads:

```sh
mkdir -p ~/.local/share/bash-completion/completions
quish completions bash > ~/.local/share/bash-completion/completions/quish
```

They cover subcommands and options, not host aliases or remote paths.

### Sharing a login (Linux)

Set `control_master = "auto"` and `control_persist = "10m"` in `[defaults]`
or a host block to reuse one authenticated connection across commands and
`quish cp`. The corresponding `--control-master` and `--control-persist`
flags override configuration. `no` (default) forces a fresh login; `require`
uses only an existing master and never prompts. The starter sets the idle
timeout (`0` by default, or seconds/minutes/hours such as `30s`, `10m`, `1h`,
maximum `24h`). Sharing needs a private mode-0700 `$XDG_RUNTIME_DIR`.

**Any process with your local UID can use a live login.** Leave sharing off
for sensitive accounts or shared UIDs. With `QUISH_OIDC_TOKEN`, set a distinct
non-secret `oidc_profile` (`--oidc-profile`) per OIDC account; without one,
`auto` connects directly and `require` fails. A shared login must match the
requested remote user. Reuse checks the current host trust and selected public
key, but does **not** validate a new password or bearer token. Removing a key
or changing a password does not terminate an existing login.

```sh
quish --control-master auto --control-persist 10m prod uptime
quish cp --control-master require report prod:/tmp/report
quish --control-master no prod id  # independent login, even with a running master
quish control check prod
quish control stop prod      # drain active invocations
quish control exit prod      # revoke immediately
quish control list           # local IDs, no credentials or paths
quish control exit --id ID   # works after changing identity or host trust
```

The idle clock starts after the last invocation and its channels have been
cleaned up. An unused forwarding listener or a copy between files still counts
as active. QUIC keep-alives do not reset this clock. `stop` refuses new
invocations but lets existing ones finish; use `exit` to interrupt them too.

After a crash or network loss, check remote effects before retrying a command
or upload. Once the old master is gone, a new `auto` invocation can replace
its stale socket and log in again. A changed or removed host pin blocks reuse:
verify the host independently before updating trust. Use `control list` and
`exit --id` to retire the old login. The list also names the process of a master
that is still logging in or was started by an incompatible `quish` version. End
such a master with `kill`. For diagnostics set `RUST_LOG=quish::mux=debug`;
the CLI logs to stderr and a master started with debugging sends lifecycle
events to local syslog when available. Match the ID from `control check`.

Server login expiry still limits new channels, including later files in a
copy or new forwarded connections. If admission expires during channel
setup, `login expired` means the server refused to start that operation.
Failed operations are not replayed.
A shell or command that is still running keeps its expired login alive, while
the next `auto` invocation logs in again. `control list` shows the old login as
draining, and only `control exit --id` still reaches it.
Forwards belong only to the invocation that requested them. When admission
expires, listeners release their ports while established bridges drain.
A master allows 16 simultaneous channels, at most eight per invocation.
Copies and forwards share up to 12 of those slots, including at most six
remote listeners. A folder copy uses several, but leaves some free for others. If
none is free for five seconds, a busy master refuses the new channel; it never falls
back to another login.

## File transfer

`quish cp` copies files and folders to or from a server, scp-style. Exactly one of
SRC/DST is remote (`[user@]host:path`); a trailing `/` on the destination means
"into that directory". Folders are copied recursively in both directions; symlinks in
them are skipped, never followed. Remote files are read and written **as the
authenticated user** — the `open()`, `mkdir()` or listing runs in the setuid'd session
helper, never as root or the worker.

```sh
quish cp ./notes.txt user@host:notes.txt        # upload a file
quish cp user@host:/etc/hostname ./hostname     # download a file
quish cp ./project user@host:project/           # upload a folder (recursive)
quish cp user@host:project ./backup/            # download a folder (recursive)
```

Downloading a folder needs a client and a server of version 0.4.0 or newer.

With a destination directory, the source `.` copies the contents of that folder into
the existing directory. A local source `..` arrives under the folder's real name; for a
remote `..`, name a new destination instead.

Auth matches a shell login: password (or `QUISH_PASSWORD`), or `-i <key>` for pubkey.

If something fails, `quish cp` says why and exits with 1. The reason for a failure on
the server needs quishd 0.6.0 or newer:

```
quish: cannot upload to "/etc/motd": permission denied
```

On a terminal, stderr shows bytes transferred, elapsed time and average bytes
per second, then a total for each completed file and folder. Only
uploads with a known, nonzero size show a percentage. Redirect stderr or use
`quish cp -q` (`--quiet`) to suppress progress and totals, not errors. Ctrl-C
cancels the copy with status 130, SIGHUP and SIGTERM with 129 and 143.
An unfinished download leaves nothing behind. A byte count is not a publication
receipt.

Each file is published **on its own**, not the whole directory tree at once. Recursive
copies handle up to eight files at a time. They start in sorted order, parents before
children, but may finish in another. After a failure, such as a file you may not read or
a name that is not UTF-8, nothing new starts. Files already under way still finish, and
earlier ones stay. For a single local file with a non-UTF-8 name, specify an explicit
UTF-8 remote filename. New folders take the source folder's mode subject to
umask, but always give their owner full access, so that read-only folders can be
filled. Set a stricter mode after the copy if you need one. Files in a downloaded
folder also take their source's mode subject to umask, while a file downloaded on its
own is readable only by you.

A folder download merges into an existing folder of the same name and replaces files
in it. It refuses names from the server that could lead out of the destination, and
does not follow symlinks inside it.

Replacement requires write and search permission on the destination directory. It changes
the inode: existing hard links and open descriptors still refer to the old file.
Downloads rename a private temporary file over the local destination; they
do not preserve its old permissions or follow a destination file symlink.
They refuse to replace a device, FIFO, socket or directory.
A successful flush and atomic rename do not guarantee durability after a crash.

The server refuses symlinks and other non-regular destinations,
preserves existing file permissions, and applies the source mode subject to
umask for new files. The destination filesystem must support Linux `O_TMPFILE`
and hard links. If the connection fails after sending the complete upload,
publication may already have succeeded. Check the destination before retrying;
`quish` does not retry automatically.

## Port forwarding

Both directions are **off by default** and **loopback-only** — a forward can only
reach or expose `127.0.0.0/8` / `::1`, never a routable address.

- **Local (`-L [bind:]lport:rhost:rport`)** — enabled by the server's
  `--allow-forward` (or `allow_forward = true`). Connections to the client's
  local port tunnel to `rhost:rport` on the server. `rhost` must be `localhost`
  or a loopback IP address; other hostnames are refused without a lookup.
- **Remote (`-R [bind:]rport:lhost:lport`)** — enabled by the server's
  `--allow-remote-forward` (or `allow_remote_forward = true`). The server binds a
  loopback listener on `rport` (refusing non-loopback binds and ports `<1024`);
  each inbound connection is tunneled back to the client, which dials
  `lhost:lport`.

```sh
# expose the client's 127.0.0.1:3000 as 127.0.0.1:8080 on the server
quish -N -R 8080:127.0.0.1:3000 user@host   # server started with --allow-remote-forward
```

As in OpenSSH, forwards run alongside the shell or command, including those from
a host block in the configuration. Use `-N` to forward without either, until
interrupted. With a shell or command, a forward that cannot start is only a
warning; with `-N` it is an error. When the shell or command ends, `quish` stops
listening, waits for connections already forwarded to finish, then exits with its
status. Ctrl-C ends that wait. Always use `-N` in services and cron jobs: a shell
without a terminal ends as soon as its input does, and the forwards with it.

## Jump hosts

Reach a server that only another server can reach:

```sh
quish -J bastion alice@web.internal
quish cp -J bastion report alice@web.internal:
```

`-J` takes an alias or `[user@]host[:port][/path]`. A host block can set it as
`jump = "bastion"`, and `-J none` overrides that. There can be one jump host, not a
chain.

You log in to the jump host, and then through it **directly to the target**. That
second connection is encrypted and verified from end to end. The jump host sees the
target's address and how much data flows, but no content and no credentials.

- **Host keys:** both servers are checked against `known_hosts`. The target has its
  entry under its own `host:port`, whichever way you reach it.
- **Credentials:** each login has its own. `-i`, `QUISH_PASSWORD`, `QUISH_TOTP` and
  `QUISH_OIDC_TOKEN` are for the target and never go to the jump host. That one uses
  the key from its host block or `[defaults]`, or asks. Questions name the host.
- **Names:** the jump host looks up the target's name, not your computer.
- **Shared logins:** the login to the jump host [can be shared](#sharing-a-login-linux),
  the one to the target cannot. With `auto` it is a login of its own.

### Allow jumps

**Off by default.** List the targets in the jump host's `server.toml`:

```toml
allow_jump_to = ["web.internal:4433", "10.0.0.5:*"]
```

| Entry | Allows |
| --- | --- |
| `web.internal:4433` | This name and port |
| `web.internal:*` | Every port of this name |
| `[2001:db8::5]:4433` | An IPv6 address |
| `*:4433` | This port on every host |
| `*` | Every target |

- The name must be the one that the client uses, in upper or lower case.
  `web.internal` does not allow its address, and the other way round.
- **`*` includes the jump host itself and every UDP service that it can reach**, not
  only quish. Prefer a list.
- Every account that may log in may jump, also one whose shell is `nologin`. That makes
  accounts possible that can do nothing else.
- Connections come from a process of the logged-in user, so firewall rules for users
  apply.
- The target sees the jump host's address. Its [limits](#connection-limits) for each
  source and its delay after failed logins then apply to all who jump together.
- The log has the [start and end](#login-records) of each jump.

Only the jump host needs 0.6.0. The target can be older.

## Deployment

`dist/` ships a systemd unit, a [PAM policy](#pam-policy) for each package format, and
a `sysusers.d` entry for the `quish` account.

**Upgrading a package does not restart `quishd`**, because a restart ends every
session. The previous version keeps running until you run `systemctl restart quishd`,
so do that soon after a security fix. If `quishd` is enabled or running, the package
checks `/etc/quish/server.toml` with the new version and prints a warning if it would
not start. If a drop-in replaces `ExecStart`, run
[`--check-config`](#run) with those flags yourself.

### PAM policy

The packages install `/etc/pam.d/quish`, which **follows the rules of your system**, as
`sshd` does: `common-auth`, `common-account` and `common-session` on Debian and Ubuntu,
`password-auth` and `postlogin` on Fedora and its relatives. So `pam_faillock`, SSSD,
LDAP or extra account rules that you set up there also apply to quish. Upgrades keep a
file that you have edited; compare it with the new one then.

- **Test a fresh login for each kind of account** after a change to these rules, while
  another login stays open.
- **Delays:** `quishd` answers a refused password, and asks for a one-time code after any
  password, after 4 seconds at the earliest. Current distributions need up to 2.5
  seconds to refuse one. If yours needs longer, the answer shows whether the password
  was wrong, and `quishd` logs a warning. Then reduce the delay of `pam_faildelay`.
- **Logins with keys and OIDC** use only the account rules, as in OpenSSH. They neither
  count as failures in `pam_faillock` nor suffer from them.
- **Systemd sessions:** `pam_systemd` moves each shell and command out of
  `quishd.service` into a session that `loginctl` lists. This added about 40 ms to each
  in our tests. Copies and forwards open no PAM session and stay in the service.
- `pam_selinux` is left out, so sessions keep the SELinux context of `quishd`.

### Cryptography rollout

1. **Inventory before touching the listener.** In a restricted change record,
   list each endpoint and resolved alias, client and daemon build IDs, PAM
   feature and service policy, DER SHA-256, pin minima and overlap deadlines
   (`quish known-hosts list` in each actual login environment). Include CI,
   timers, unattended copies and forwarding clients. For each account record
   owner, authorized key algorithms and fingerprints, enabled methods, MFA
   enrollment status and required minimum. Include the [issuer inventory](#oidc-bearer-experimental).
   Never collect credentials or secret paths. Announce a cutoff and test a
   console login, backup recovery and service restart independent of Quish.
2. **Canary transport only.** Restrict a separate UDP endpoint to testers;
   use the existing protected host pair and unchanged account restrictions.
   For example, on the same host with the production configuration:

   ```sh
   # Use a copy retaining all restrictions, with allow_users narrowed to testers.
   sudo quishd --config /etc/quish/canary.toml --listen 127.0.0.1:4443
   # Upgraded client, separate terminal; OLD is the independently verified digest.
   quish known-hosts add 127.0.0.1:4443 "$OLD"
   RUST_LOG=quish=debug quish alice@127.0.0.1:4443 id -un
   ```

   Carry over any existing `--minimum p384`. Check the expected account,
   reconnect and exercise the real jobs. Move matched pairs together; don't
   retry a transport error as a password failure. Isolate or shut down older
   listeners **before** enforcing stricter policy, including on replicas.
3. **Change one identity layer at a time.** Deploy verification support to all
   peers before using new generation defaults. Follow [host rotation](#server-trust-and-rotation)
   independently of [user enrollment](#client-auth). Verify fresh composite
   sessions and enroll [MFA](#two-factor-totp) before raising minima. Reconnect
   after enforcement and check rejected alternatives. Track successful methods
   and transport versus authentication failures in restricted logs; a generic
   401 is not evidence that an account exists.
4. **Stop or roll back** on pin drift, unexpected methods, failed fresh logins,
   resource regressions or SIGSYS. Check kernel audit records for the blocked
   syscall; don't bypass seccomp. Use only binaries tested to enforce the
   active transport, pin store, host minima, MFA and account policy. Never
   restore stale authorization data. Only switch back to a trusted,
   uncompromised pair inside its authorized overlap. Otherwise use the
   independent console to repair forward; never reset pins or revive revoked keys.
5. **Retire only after the announced window closes** and owners have recorded
   fresh successful logins for every affected person and automated job. Schedule
   these checks before old pins expire. Retire old pins on every client, remove
   standalone classical authorizations and confirm denial on every listener.
   Remove legacy proof decoding in a coordinated release only once no supported
   deployment needs it. Keep the classical components of approved hybrids.
   Classical host trust still rules out an end-to-end PQ authentication claim.

### Release measurements

Run the following on the baseline and candidate on the same hardware, kernel,
CPU limits and release profile. Keep the outputs with build IDs and compare
like modes, not a debug build against production.

```sh
cargo build --locked --release --workspace
cargo test --locked --release -p quish-server --test e2e -- --ignored --nocapture
dist/test/run-privsep-e2e.sh
getconf CLK_TCK
dist/test/measure-mux.py --samples 5 --rtt-ms 40
dist/test/measure-load.sh   # builds both versions itself; optional baseline revision
```

The multiplexing probe compares separate cold, warm and direct commands on
loopback and through a delayed UDP relay. It checks server login and connection
IDs, reports median idle master RSS and descriptor count, and times `control
exit` through process termination. It needs Linux and Python 3.9 or later.

The load comparison starts sandboxed production servers of the last release and the
working tree in Podman, and connects many clients at once and at a steady rate,
without logging in. Its trials alternate between the versions. Small differences are
noise: repeat a result before trusting it, and discard runs with a large
`longest_stall`. `lost_packets` counts UDP packets that overflowed a receive buffer.

`run-privsep-e2e.sh` uses three containers: Debian, Fedora with the RPM's PAM policy, and
Debian booted with systemd for the logind sessions.

The Podman image runs production key logins without PAM, then the PAM suite
with privilege separation and enforcing seccomp (including shell, exec, `cp`
and both forwards). Dev and PAM tests also reconnect through a lossy relay
limited to 1200-byte UDP payloads. Compare `preauth` lines: total client UDP
payload bytes sent/received through Quinn connect completion, p50/p95 connect
time, server CPU ticks across the batch (divide by `CLK_TCK` for seconds),
and separate process RSS high-water marks including startup. The dev worker
is the single daemon. No login is sent. Repeat batches to account for tick
resolution and scheduling noise. These are loopback measurements, not full
wire captures. For older builds without this probe use equivalent measurements
from isolated matched peers, never weaken the candidate to get a baseline.

Before tagging, run `cargo fmt --all --check`, `cargo clippy --workspace
--all-targets -- -D warnings`, repeat Clippy with `--all-features` before `--`,
and run `cargo test --workspace`, `cargo +nightly udeps --workspace --all-targets
--all-features`, `cargo outdated --workspace`, `cargo audit` and `cargo deny check`.
Review dependency and measurement changes before promotion. `cargo deny check`
includes PAM. New duplicate versions fail the check; inspect their parents with
`cargo tree --workspace --all-features --target all -d` and remove obsolete
version exceptions from `deny.toml` when upstream requirements converge.

## Hardening

64 KiB frame cap; address validation before any handshake work (one extra round
trip per connection); [limits on connections](#connection-limits) for each source,
IPv6 site and account; exponential auth backoff for each source; small stream and
buffer limits until login; five minutes to complete a login; per-connection
channel and auth-attempt caps; at most 256 live shells, commands and transfers
per account; auth deadline; QUIC idle timeout (with client
keep-alive so idle shells survive); centralized constant-time auth-failure floor
(identical 401 for every failure cause). The frame decoder, the login
headers and the HTTP/3 and WebTransport parsers are fuzzed (`cargo +nightly fuzz
run decode --fuzz-dir quish-proto/fuzz`, and the same with `login` and `session`).

### Connection limits

These settings exist only in the server TOML:

| Setting | Default | Applies to |
| --- | ---: | --- |
| `max_pending_per_source` | 32 | Connections without a login from one source: an IPv4 address or IPv6 /64 |
| `max_pending_per_site` | 64 | The same from one IPv6 /48, which is what one site usually gets |
| `max_pending` | 512 | The same in total. From a quarter of it on, new connections are refused at random |
| `max_connections_per_user` | 256 | Logged-in connections of one account, under all its names. Not in dev mode |

A connection leaves the first three counts when it logs in, so any number of people
can work behind one address. Two situations need attention there:

- **Many people log in at the same moment**, or leave password prompts open. Raise
  `max_pending_per_source`, and `max_pending_per_site` for IPv6. Keep the latter
  below a quarter of `max_pending`; otherwise one site alone can get others refused.
  Regardless of these settings, a source can start 32 connections at once and then
  two per second, and a site twice as many. Further ones are refused; try again.
- **Someone behind the address keeps failing to log in.** This delays every login
  from the same source by up to 30 seconds.

A login over `max_connections_per_user` fails like a wrong password. Only the log
gives the reason, `failure_category="connection_limit"`. A client that vanished
without closing its connection still counts for up to two minutes.

A flood from many unrelated networks can still cause random refusals, as with OpenSSH.

### Authorization and sandbox

Server-side authorization: `allow_users` / `deny_users` (config keys, or the
repeatable `--allow-user` / `--deny-user` flags) scope who may log in, sshd-style.
`deny_users` always wins and covers every name sharing a denied user's UID (so
`root` also denies `toor`); a non-empty `allow_users` is an exhaustive allowlist;
both empty means every authenticated user is permitted. The policy is enforced at
the auth verdict, so a rejected user is indistinguishable from a bad credential
(the same generic, constant-time-floored 401 — no policy-specific signal reaches
the client). Both dev and privsep modes.

An account whose shell runs no commands, such as `/usr/sbin/nologin` or
`/bin/false`, can use neither a shell nor commands nor `quish cp`. As with
OpenSSH, it can still log in and use port forwards and [jumps](#jump-hosts) where
those are enabled. Use `deny_users` or `allow_users` to keep such accounts out
entirely.

The network-facing worker is privilege-separated: it binds as root, then
`chroot`s to an empty dir, `setuid`s to the unprivileged `quish` account, and
installs a **seccomp-bpf syscall allowlist** — after that the worker may call
only the ~50 syscalls it legitimately makes (QUIC/TLS/HTTP/3 I/O, the tokio reactor,
memory/thread management), so a memory-corruption exploit in the untrusted
parsing can't reach `ptrace`, `execve`, `io_uring`, raw sockets, `openat`, etc.
The filter is enforcing by default (unlisted syscall → the worker is killed and
the connection drops); `--no-seccomp` (or `no_seccomp = true`) is an escape
hatch for a kernel/glibc regression. The host key, auth verdicts, and session
spawning stay in the root monitor, which the filter does not touch.

### Login records

By default `quishd` logs who logged in, from where and what they started. With the
packaged service, use `journalctl -u quishd`. Lines of one connection share its
`conn_id`, which starts again at 1 when the service restarts.

| Message | Fields |
| --- | --- |
| `authentication denied` | `conn_id`, `peer`, `failure_category`; `auth_algorithm` and `user` if known |
| `authentication accepted` | `conn_id`, `peer`, `user`, `auth_algorithm`, `backend`, `mfa` |
| `authenticated` | `conn_id`, `peer`, `user` |
| `session started`, `session ended` | `session_id`, `conn_id`, `user`, `kind` (`shell`, `command` or `jump`); `exit_code` at the end. For a jump also `target`, the entry of `allow_jump_to` |

`accepted` means that the credentials and account policy passed, `authenticated`
that the connection is now logged in. A denied login names the account only if its
credentials were correct, because people sometimes type a password as the name.
Commands and credentials are never logged, and neither are file copies. Clients
see none of this. To ban sources that keep failing, match `peer=` on
`authentication denied` lines.

**Read only root's lines for this**, as in `journalctl -u quishd _UID=0`. With the
[packaged PAM policy](#pam-policy), sessions leave the service and so do their log
lines. Without `pam_systemd` they stay inside, and whatever a user sends to the system
log, for example with `logger`, also appears under `-u quishd` and can imitate these
lines.

`RUST_LOG` replaces the default `quishd=info,quish_auth=info`, so keep both parts
when you set it.

## Security reports

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. The packages also
contain the licences of the libraries they include, in `*-third-party-licenses.txt`.

Unless you state otherwise, any contribution you submit for inclusion in quish, as
defined in the Apache-2.0 licence, is licensed under both, without additional terms.
