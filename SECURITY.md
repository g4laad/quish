# Security policy

quish has not been audited yet. Reports are welcome, for the server and the client.

## Report a vulnerability

[Report it privately on GitHub](https://github.com/g4laad/quish/security/advisories/new).
You need a GitHub account. Please do not open a public issue or pull request before
a fix is released.

Include, if you can:

- the version (`quishd --version` or `quish --version`) and how you installed it
- the relevant settings, without keys, passwords, TOTP secrets or the secret path
- steps or code that reproduce the problem
- what an attacker needs, and what they gain

## If the signing key of the RPMs leaks

We publish an advisory that names the old key, and a new release that is signed with a
new one. Remove the old key then, because RPM does not notice a revocation by itself:
`rpm -q gpg-pubkey --qf '%{NAME}-%{VERSION}-%{RELEASE} %{SUMMARY}\n'` lists the keys, and
`sudo rpm -e` removes one. The checksums and attestations of older releases stay valid.

## Supported versions

Only the latest release gets security fixes.
