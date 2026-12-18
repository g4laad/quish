## Coordinated QUIC upgrade required

Upgrade clients and servers together. Both endpoints must speak application protocol v3: login happens once per QUIC connection, and subsequent channels carry no credentials. Protocol v2 peers are incompatible. Classical-only peers fail during TLS setup before login. There is no downgrade, resumption or 0-RTT. This is **hybrid X25519MLKEM768 key exchange with classical host authentication**, not end-to-end post-quantum authentication.

- Preserve the existing DER certificate, private key and SHA-256 pins. Production requires both files. Only on a new installation, provision with `sudo quishd --provision-host-key /var/lib/quishd/host_key.der` in a root-owned 0700 directory and independently verify the digest before `quish known-hosts add`. New hosts use P-384.
- Canary matched peers on a restricted endpoint. `RUST_LOG=quish=debug` reports host signature and connection timing/bytes. Treat transport failures separately from login failures. Do not disable seccomp.
- Upgrade verifiers before generating new identities. `quish keygen` now defaults to `ssh-mldsa44-ed25519`. Test each user and job on a fresh connection before enforcing composite or MFA policy. Rotate hosts separately. No older endpoint may bypass active minima.
- Keep an independently tested management login. Roll back only to policy-compatible binaries and only restore an uncompromised, still-authorized pair during overlap. Otherwise repair through management access. Never erase pins or reauthorize revoked keys.

See **Deployment → Cryptography rollout** in the tagged README for inventory, measurements, recovery and retirement gates.
