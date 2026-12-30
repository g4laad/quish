//! Public-key auth: signed, channel-bound tokens verified against a per-server
//! `authorized_keys` file (OpenSSH composite or classical identities).
//!
//! The token is single-round-trip and replay-proof: its signature covers the
//! TLS channel binding (so it can't be replayed on another connection) plus a
//! timestamp (belt-and-braces against a captured binding). See [`Token`].

use std::io::Read;
use std::os::unix::fs::OpenOptionsExt; // custom_flags -> O_NOFOLLOW
use std::{path::PathBuf, time::SystemTime};

use base64::prelude::{BASE64_STANDARD, Engine};
use ed25519_dalek::{Signer, Verifier};
use serde::{Deserialize, Serialize};
use ssh_key::{getrandom::SysRng, rand_core::UnwrapErr};

use crate::{AuthBackend, ConnInfo, Credentials, Verdict};

pub(crate) mod proof;
use ssh_key::public::{EcdsaPublicKey, Ed25519PublicKey, KeyData};

/// Domain-separation tag prepended to every signature payload.
const TOKEN_DOMAIN: &[u8] = b"quish-pubkey-auth-v1";

/// Accepted clock skew between client and server timestamps, each direction.
const TIMESTAMP_WINDOW_SECS: u64 = 600;

/// Hard cap on how much of an `authorized_keys` file we read. A single ed25519
/// line is ~80 bytes; this comfortably holds hundreds of keys while bounding a
/// hostile file (device/FIFO/huge file) the target user may have planted.
const MAX_AUTHORIZED_KEYS_BYTES: u64 = 64 * 1024;

/// Read up to the cap from `path`, refusing to follow a final-component symlink
/// and refusing anything that isn't a regular file. Returns `None` on any
/// problem (missing, symlink, non-regular, unreadable) — caller treats that as
/// "not authorized", identical to today.
fn read_authorized_keys(path: &std::path::Path) -> Option<Vec<u8>> {
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = f.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_AUTHORIZED_KEYS_BYTES {
        return None; // reject FIFO/device/dir/socket
    }
    let mut buf = Vec::new();
    f.by_ref()
        .take(MAX_AUTHORIZED_KEYS_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    // Reject the whole file even if it grew after metadata() and the prefix matched.
    if buf.len() as u64 > MAX_AUTHORIZED_KEYS_BYTES {
        return None;
    }
    Some(buf)
}

/// Does an `authorized_keys` line list `pubkey`? Blank/comment lines never match.
///
/// The comment after a key may be in any encoding.
fn key_line_matches(line: &[u8], pubkey: &KeyData) -> bool {
    let line = String::from_utf8_lossy(line);
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return false;
    }
    ssh_key::PublicKey::from_openssh(line).is_ok_and(|pk| pk.key_data() == pubkey)
}

/// A parsed pubkey auth token (Bearer credential), postcard+base64 on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    pub username: String,
    /// Raw ed25519 public key (32 bytes).
    pub pubkey: [u8; 32],
    /// Client's unix timestamp (seconds) when the token was minted.
    pub timestamp: u64,
    /// ed25519 signature over [`signing_payload`] (64 bytes; `Vec` because serde
    /// derives only cover arrays up to 32).
    pub signature: Vec<u8>,
}

/// Bytes signed by the client and re-derived by the server. Layout:
/// `DOMAIN || channel_binding(32) || username || timestamp_le(8)`.
fn signing_payload(binding: &[u8; 32], username: &str, timestamp: u64) -> Vec<u8> {
    let mut p = Vec::with_capacity(TOKEN_DOMAIN.len() + 32 + username.len() + 8);
    p.extend_from_slice(TOKEN_DOMAIN);
    p.extend_from_slice(binding);
    p.extend_from_slice(username.as_bytes());
    p.extend_from_slice(&timestamp.to_le_bytes());
    p
}

/// A public key that quish can log in with.
#[derive(Clone)]
pub struct PublicKey(KeyData);

impl PublicKey {
    fn new(key: &KeyData) -> anyhow::Result<Self> {
        anyhow::ensure!(
            matches!(
                key,
                KeyData::Ed25519(_)
                    | KeyData::MlDsa44Ed25519(_)
                    | KeyData::Ecdsa(EcdsaPublicKey::NistP384(_))
            ),
            "expected an OpenSSH ML-DSA-44/Ed25519, Ed25519 or ECDSA P-384 identity"
        );
        Ok(Self(key.clone()))
    }

    /// Fingerprint the actual signing identity, not its filename, comment or
    /// independently replaceable `.pub` sidecar.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.0)
    }

    /// The name of the key type in OpenSSH.
    pub fn algorithm(&self) -> String {
        self.0.algorithm().to_string()
    }

    /// The key as SSH protocols encode it.
    pub fn to_wire(&self) -> anyhow::Result<Vec<u8>> {
        use ssh_key::encoding::Encode;

        let mut wire = Vec::new();
        self.0.encode(&mut wire)?;
        Ok(wire)
    }

    /// Start a proof bound to `binding` for `username`, timestamped now.
    pub fn unsigned<'a>(
        &'a self,
        username: &'a str,
        binding: &[u8; 32],
    ) -> anyhow::Result<Unsigned<'a>> {
        self.unsigned_at(username, binding, now_secs())
    }

    /// Like [`unsigned`](Self::unsigned), but dated `timestamp` in Unix seconds.
    pub fn unsigned_at<'a>(
        &'a self,
        username: &'a str,
        binding: &[u8; 32],
        timestamp: u64,
    ) -> anyhow::Result<Unsigned<'a>> {
        let message = match &self.0 {
            KeyData::Ed25519(_) => signing_payload(binding, username, timestamp),
            key => proof::message_for(key, username, timestamp, binding)?,
        };
        Ok(Unsigned {
            key: self,
            username,
            timestamp,
            message,
        })
    }
}

/// A login proof that only lacks the signature.
pub struct Unsigned<'a> {
    key: &'a PublicKey,
    username: &'a str,
    timestamp: u64,
    message: Vec<u8>,
}

impl Unsigned<'_> {
    /// The bytes to sign.
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// Finish with a signature in SSH encoding, as an agent returns it.
    pub fn with_wire_signature(self, signature: &[u8]) -> anyhow::Result<String> {
        let signature = ssh_key::Signature::try_from(signature)
            .map_err(|e| anyhow::anyhow!("parsing the signature: {e}"))?;
        self.finish(&signature)
    }

    /// Returns the token that goes in `Authorization: Bearer <...>`.
    fn finish(self, signature: &ssh_key::Signature) -> anyhow::Result<String> {
        // Also refuses another algorithm than that of the key.
        self.key
            .0
            .verify(&self.message, signature)
            .map_err(|_| anyhow::anyhow!("the signature does not match the key"))?;
        match &self.key.0 {
            KeyData::Ed25519(key) => {
                let token = Token {
                    username: self.username.to_string(),
                    pubkey: key.0,
                    timestamp: self.timestamp,
                    signature: signature.as_bytes().to_vec(),
                };
                Ok(BASE64_STANDARD.encode(postcard::to_stdvec(&token)?))
            }
            _ => proof::token(self.message, signature),
        }
    }
}

/// An OpenSSH private key file. Its public part is readable while it is locked.
/// Dropping it wipes the private key.
pub struct Identity {
    key: ssh_key::PrivateKey,
    public: PublicKey,
}

impl Identity {
    pub fn from_openssh(pem: &[u8]) -> anyhow::Result<Self> {
        let key = ssh_key::PrivateKey::from_openssh(pem)
            .map_err(|e| anyhow::anyhow!("parsing private key: {e}"))?;
        Self::new(key)
    }

    fn new(key: ssh_key::PrivateKey) -> anyhow::Result<Self> {
        let public = PublicKey::new(key.public_key().key_data())?;
        Ok(Self { key, public })
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// Whether the private key is encrypted and needs [`unlock`](Self::unlock).
    pub fn is_locked(&self) -> bool {
        self.key.is_encrypted()
    }

    /// Decrypt the private key, or return `None` if the passphrase is wrong. Some
    /// damaged files look the same. This is slow on purpose, so keep it off async
    /// threads.
    pub fn unlock(&self, passphrase: &str) -> anyhow::Result<Option<Self>> {
        match self.key.decrypt(passphrase) {
            Ok(key) => Self::new(key).map(Some),
            Err(ssh_key::Error::Crypto) => Ok(None),
            Err(e) => Err(anyhow::anyhow!("decrypting private key: {e}")),
        }
    }

    /// Mint a token bound to `binding` for `username`, timestamped now.
    pub fn prove(&self, username: &str, binding: &[u8; 32]) -> anyhow::Result<String> {
        self.prove_at(username, binding, now_secs())
    }

    /// Like [`prove`](Self::prove), but dated `timestamp` in Unix seconds.
    pub fn prove_at(
        &self,
        username: &str,
        binding: &[u8; 32],
        timestamp: u64,
    ) -> anyhow::Result<String> {
        let unsigned = self.public.unsigned_at(username, binding, timestamp)?;
        let signature = self
            .key
            .try_sign(unsigned.message())
            .map_err(|e| anyhow::anyhow!("signing the login: {e}"))?;
        unsigned.finish(&signature)
    }
}

/// The key named by an identity file.
pub enum KeyFile {
    Private(Box<Identity>),
    Public(PublicKey),
}

impl KeyFile {
    /// Tell a private key from a `.pub` line by the contents.
    pub fn from_openssh(contents: &[u8]) -> anyhow::Result<Self> {
        // As in `authorized_keys`, the comment may be in any encoding.
        let line = zeroize::Zeroizing::new(String::from_utf8_lossy(contents).into_owned());
        match ssh_key::PublicKey::from_openssh(line.trim()) {
            Ok(key) => PublicKey::new(key.key_data()).map(Self::Public),
            Err(_) => Identity::from_openssh(contents).map(|key| Self::Private(Box::new(key))),
        }
    }

    pub fn public(&self) -> &PublicKey {
        match self {
            Self::Private(identity) => identity.public(),
            Self::Public(key) => key,
        }
    }
}

fn fingerprint(key: &KeyData) -> String {
    key.fingerprint(ssh_key::HashAlg::Sha256).to_string()
}

/// Whether `authorization` logs `username` in on this connection only, with the
/// key that has this fingerprint. For a client that got it from another process.
pub fn is_proof_of(
    authorization: &str,
    key_fingerprint: &str,
    username: &str,
    binding: &[u8; 32],
) -> bool {
    match crate::parse_authorization(Some(authorization)) {
        Some(Credentials::SignedToken(token)) => {
            token.username == username
                && fingerprint(&KeyData::Ed25519(Ed25519PublicKey(token.pubkey))) == key_fingerprint
                && token.verify(binding)
        }
        Some(Credentials::Proof(proof)) => {
            proof.username == username
                && fingerprint(&proof.key) == key_fingerprint
                && proof.verify(binding)
        }
        _ => false,
    }
}

#[derive(Clone, Copy)]
pub enum KeyAlgorithm {
    MlDsa44Ed25519,
    P384,
    Ed25519,
}

/// Generate a fresh OpenSSH identity for pubkey auth. Returns the
/// private key as an OpenSSH PEM (wrapped in `Zeroizing` so it is wiped on
/// drop) and the single `authorized_keys` line for the matching public key.
/// Randomness comes from the OS CSPRNG. A passphrase encrypts the private key as
/// OpenSSH does: AES-256-CTR with bcrypt.
pub fn generate_keypair(
    comment: &str,
    algorithm: KeyAlgorithm,
    passphrase: Option<&str>,
) -> anyhow::Result<(zeroize::Zeroizing<String>, String)> {
    let algorithm = match algorithm {
        KeyAlgorithm::MlDsa44Ed25519 => ssh_key::Algorithm::MlDsa44Ed25519,
        KeyAlgorithm::P384 => ssh_key::Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP384,
        },
        KeyAlgorithm::Ed25519 => ssh_key::Algorithm::Ed25519,
    };
    let mut key = ssh_key::PrivateKey::random(&mut UnwrapErr(SysRng), algorithm)
        .map_err(|e| anyhow::anyhow!("generating key: {e}"))?;
    key.set_comment(comment);
    let pub_line = key
        .public_key()
        .to_openssh()
        .map_err(|e| anyhow::anyhow!("encoding public key: {e}"))?;
    if let Some(passphrase) = passphrase {
        key = key
            .encrypt(&mut SysRng, passphrase)
            .map_err(|e| anyhow::anyhow!("encrypting private key: {e}"))?;
    }
    let pem = key
        .to_openssh(ssh_key::LineEnding::LF)
        .map_err(|e| anyhow::anyhow!("encoding private key: {e}"))?;
    Ok((pem, pub_line))
}

/// Decode a Bearer credential back into a [`Token`]. `None` on any malformation —
/// the registry maps that to the same generic failure as everything else.
pub(crate) fn parse_token(b64: &str) -> Option<Token> {
    let bytes = BASE64_STANDARD.decode(b64.trim()).ok()?;
    let (token, rest) = postcard::take_from_bytes(&bytes).ok()?;
    rest.is_empty().then_some(token)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Resolves a username to its `authorized_keys` path. Lets the monitor point at
/// the *target* user's home (`~alice/.config/quish/authorized_keys`) while dev
/// mode uses one fixed file. May block, and must return only a path that nobody
/// but the user or root can change.
pub type KeysResolver = std::sync::Arc<dyn Fn(&str) -> Option<PathBuf> + Send + Sync>;

/// Verifies signed tokens against a per-user `authorized_keys` file.
pub struct PubkeyBackend {
    resolver: KeysResolver,
}

impl std::fmt::Debug for PubkeyBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PubkeyBackend").finish()
    }
}

impl PubkeyBackend {
    /// One fixed `authorized_keys` file for every user (dev / single-home setups).
    /// Deliberately separate from `~/.ssh/authorized_keys`.
    pub fn new(authorized_keys: PathBuf) -> Self {
        Self::with_resolver(std::sync::Arc::new(move |_| Some(authorized_keys.clone())))
    }

    /// Resolve the `authorized_keys` path per target username.
    pub fn with_resolver(resolver: KeysResolver) -> Self {
        Self { resolver }
    }
}

#[async_trait::async_trait]
impl AuthBackend for PubkeyBackend {
    fn name(&self) -> &'static str {
        "pubkey"
    }

    fn supports(&self, creds: &Credentials) -> bool {
        matches!(creds, Credentials::SignedToken(_) | Credentials::Proof(_))
    }

    async fn authenticate(&self, conn: &ConnInfo, creds: &Credentials) -> Verdict {
        let (username, timestamp) = match creds {
            Credentials::SignedToken(tok) => (&tok.username, tok.timestamp),
            Credentials::Proof(tok) => (&tok.username, tok.timestamp),
            _ => return Verdict::Deny,
        };
        if timestamp.abs_diff(now_secs()) > TIMESTAMP_WINDOW_SECS {
            return Verdict::Deny;
        }
        // Keep account lookup, file I/O and composite verification off the monitor reactor.
        // Match the complete identity before doing any signature work.
        let resolver = self.resolver.clone();
        let user = username.clone();
        let authorized = move |key: &KeyData| {
            resolver(&user)
                .and_then(|path| read_authorized_keys(&path))
                .is_some_and(|contents| {
                    contents
                        .split(|&b| b == b'\n')
                        .any(|line| key_line_matches(line, key))
                })
        };
        let binding = conn.channel_binding;
        let valid = match creds {
            Credentials::Proof(tok) => {
                let tok = std::sync::Arc::clone(tok);
                tokio::task::spawn_blocking(move || authorized(&tok.key) && tok.verify(&binding))
                    .await
                    .unwrap_or(false)
            }
            Credentials::SignedToken(tok) => {
                let key = KeyData::Ed25519(Ed25519PublicKey(tok.pubkey));
                tokio::task::spawn_blocking(move || authorized(&key))
                    .await
                    .unwrap_or(false)
                    && tok.verify(&binding)
            }
            _ => false,
        };
        if valid {
            Verdict::Allow {
                user: username.clone(),
                // The proof timestamp limits login, not the resulting connection.
                expires_at: None,
            }
        } else {
            Verdict::Deny
        }
    }
}

impl Token {
    fn verify(&self, binding: &[u8; 32]) -> bool {
        let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&self.pubkey) else {
            return false;
        };
        let Ok(sig) = ed25519_dalek::Signature::from_slice(&self.signature) else {
            return false;
        };
        vk.verify(
            &signing_payload(binding, &self.username, self.timestamp),
            &sig,
        )
        .is_ok()
    }
}

#[cfg(test)]
pub(crate) fn sign_token(
    signing: &ed25519_dalek::SigningKey,
    username: &str,
    binding: &[u8; 32],
    timestamp: u64,
) -> String {
    let pair = ssh_key::private::Ed25519Keypair::from_seed(&signing.to_bytes());
    let identity = Identity::new(pair.into()).unwrap();
    identity.prove_at(username, binding, timestamp).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn conn(binding: [u8; 32]) -> ConnInfo {
        ConnInfo {
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
            channel_binding: binding,
            challenge: None,
        }
    }

    fn build_token(pem: &[u8], username: &str, binding: &[u8; 32]) -> anyhow::Result<String> {
        Identity::from_openssh(pem)?.prove(username, binding)
    }

    const P384_KEY: &[u8] = include_bytes!("../tests/fixtures/p384");
    const P384_PUBLIC: &str = include_str!("../tests/fixtures/p384.pub");
    const VECTOR: &str = include_str!("../tests/fixtures/p384.proof");
    // OpenSSH 10.6p1 regress/unittests/sshsig/testdata, not generated by ssh-key.
    const COMPOSITE_KEY: &[u8] = include_bytes!("../tests/fixtures/mldsa44-ed25519");
    const COMPOSITE_PUBLIC: &str = include_str!("../tests/fixtures/mldsa44-ed25519.pub");

    #[test]
    fn openssh_composite_identity_and_signature() {
        let key = ssh_key::PrivateKey::from_openssh(COMPOSITE_KEY).unwrap();
        let public = ssh_key::PublicKey::from_openssh(COMPOSITE_PUBLIC).unwrap();
        assert_eq!(key.public_key().key_data(), public.key_data());
        // sshkey_sign() from OpenSSH signed the Quish input directly, not SSHSIG.
        let token = include_str!("../tests/fixtures/mldsa44-ed25519.proof").trim();
        let proof = proof::Proof::parse(token.strip_prefix(proof::PREFIX).unwrap()).unwrap();
        assert_eq!(&proof.key, public.key_data());
        assert_eq!(proof.username, "alice");
        assert_eq!(proof.timestamp, 1_700_000_000);
        assert!(proof.verify(&std::array::from_fn(|i| i as u8)));
    }

    #[test]
    fn composite_proofs_reject_component_substitution_and_wrong_lengths() {
        let binding = [42; 32];
        let name = "a".repeat(255);
        let raw = |key: &[u8], exporter: &[u8; 32]| {
            let token = build_token(key, &name, exporter).unwrap();
            BASE64_STANDARD
                .decode(token.strip_prefix(proof::PREFIX).unwrap())
                .unwrap()
        };
        let valid = |bytes: &[u8]| {
            proof::Proof::parse(&BASE64_STANDARD.encode(bytes)).is_some_and(|p| p.verify(&binding))
        };
        let original = raw(COMPOSITE_KEY, &binding);
        assert_eq!(original.len(), 4094);
        assert!(valid(&original));
        assert!(build_token(COMPOSITE_KEY, &"a".repeat(256), &binding).is_err());
        let sig = original.len() - 2484;
        let ed = original.len() - 64;
        for offset in [1, 3, 258, 258 + 1312, sig, ed] {
            let mut bad = original.clone();
            bad[offset] ^= 1;
            assert!(!valid(&bad));
        }
        let mut bad = original.clone();
        bad.push(0);
        assert!(!valid(&bad));
        assert!(!valid(&original[..ed]));
        assert!(!valid(&original[..original.len() - 1]));
        let mut swapped = original.clone();
        swapped[sig..].rotate_right(64);
        assert!(!valid(&swapped));
        let (other, _) = generate_keypair("other", KeyAlgorithm::MlDsa44Ed25519, None).unwrap();
        for different in [
            raw(other.as_bytes(), &binding),
            raw(COMPOSITE_KEY, &[43; 32]),
        ] {
            for range in [sig..ed, ed..original.len()] {
                let mut mixed = original.clone();
                mixed[range.clone()].copy_from_slice(&different[range]);
                assert!(!valid(&mixed));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn pubkey_totp_hides_first_factor_and_requires_enrollment() {
        use crate::totp::{Secret, TotpBackend, Verifier, current_code};
        use crate::{ChallengeResponse, Registry, bearer_header};
        use tokio::time::{Duration, Instant};

        const SECRET: &[u8] = b"12345678901234567890";
        let keys = keys_file_with(P384_PUBLIC);
        let backend = PubkeyBackend::with_resolver(std::sync::Arc::new(move |name| {
            (name != "unknown").then(|| keys.clone())
        }));
        let verifier =
            Verifier::new(|name| (name == "alice").then(|| Secret::sha1(SECRET.to_vec())));
        let floor = Duration::from_secs(1);
        let registry = Registry::new(
            vec![Box::new(TotpBackend::new(Box::new(backend), verifier))],
            floor,
            Default::default(),
        );
        let mut shape = None;
        let live_code = current_code(SECRET);
        for (user, binding, allowed) in [
            ("unknown", [7; 32], false),
            ("unenrolled", [7; 32], false),
            ("alice", [8; 32], false),
            ("alice", [7; 32], true),
            ("alice", [7; 32], false),
        ] {
            let header = bearer_header(&build_token(P384_KEY, user, &binding).unwrap());
            let mut login = conn([7; 32]);
            let start = Instant::now();
            let Verdict::Challenge { state, prompts } =
                registry.authenticate(Some(&header), &login).await
            else {
                panic!("expected an opaque challenge for {user}");
            };
            assert_eq!(start.elapsed(), floor);
            assert_eq!(state.token.len(), 32);
            assert_eq!(shape.get_or_insert_with(|| prompts.clone()), &prompts);
            let code = if user == "unenrolled" {
                current_code(&[])
            } else {
                live_code
            };
            login.challenge = Some(ChallengeResponse::new(state, vec![format!("{code:06}")]));
            if allowed {
                // A legacy token must not relabel the parked P-384 proof.
                let key = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
                let switched = bearer_header(&sign_token(&key, user, &binding, now_secs()));
                let start = Instant::now();
                assert_eq!(
                    registry.authenticate(Some(&switched), &login).await,
                    Verdict::Deny
                );
                assert_eq!(start.elapsed(), floor);
            }
            let start = Instant::now();
            let result = registry.authenticate(Some(&header), &login).await;
            if allowed {
                assert_eq!(
                    result,
                    Verdict::Allow {
                        user: "alice".into(),
                        expires_at: None,
                    }
                );
            } else {
                assert_eq!(result, Verdict::Deny);
                assert_eq!(start.elapsed(), floor);
            }
        }
    }

    #[tokio::test]
    async fn composite_minimum_and_whole_file_limit() {
        use crate::{Registry, UserPolicy, bearer_header};
        let binding = [7; 32];
        let ed = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        let ed_line = openssh_line(ed.verifying_key().to_bytes());
        let mut file = format!("{ed_line}\n{P384_PUBLIC}\n{COMPOSITE_PUBLIC}\n#");
        file.push_str(&" ".repeat(MAX_AUTHORIZED_KEYS_BYTES as usize - file.len()));
        let path = keys_file_with(&file);
        let registry = |policy| {
            Registry::new(
                vec![Box::new(PubkeyBackend::new(path.clone()))],
                std::time::Duration::ZERO,
                policy,
            )
        };
        let strict = registry(UserPolicy {
            require_composite_users: vec!["alice".into()],
            ..Default::default()
        });
        let normal = registry(UserPolicy::default());
        let login = conn(binding);
        let allowed = Verdict::Allow {
            user: "alice".into(),
            expires_at: None,
        };
        for token in [
            sign_token(&ed, "alice", &binding, now_secs()),
            build_token(P384_KEY, "alice", &binding).unwrap(),
        ] {
            let header = bearer_header(&token);
            assert_eq!(normal.verdict(Some(&header), &login).await, allowed);
            assert_eq!(strict.verdict(Some(&header), &login).await, Verdict::Deny);
        }
        let header = bearer_header(&build_token(COMPOSITE_KEY, "alice", &binding).unwrap());
        assert_eq!(strict.verdict(Some(&header), &login).await, allowed);
        file.push(' ');
        std::fs::write(&path, file).unwrap();
        assert_eq!(strict.verdict(Some(&header), &login).await, Verdict::Deny);
        let key = ssh_key::PrivateKey::from_openssh(COMPOSITE_KEY).unwrap();
        let pair = key.key_data().mldsa44_ed25519().unwrap();
        std::fs::write(&path, openssh_line(pair.public.ed25519().0)).unwrap();
        assert_eq!(normal.verdict(Some(&header), &login).await, Verdict::Deny);
        std::fs::write(&path, COMPOSITE_PUBLIC).unwrap();
        let component = ed25519_dalek::SigningKey::from_bytes(&pair.private.ed25519().to_bytes());
        let header = bearer_header(&sign_token(&component, "alice", &binding, now_secs()));
        assert_eq!(normal.verdict(Some(&header), &login).await, Verdict::Deny);
    }

    #[test]
    fn independent_p384_vector_and_legacy_rejection() {
        let binding = std::array::from_fn(|i| i as u8);
        let token = VECTOR.trim();
        assert!(!token.contains('.'));
        assert!(BASE64_STANDARD.decode(token).is_err());
        let proof = proof::Proof::parse(token.strip_prefix(proof::PREFIX).unwrap()).unwrap();
        assert!(proof.verify(&binding));
        let key = Identity::from_openssh(P384_KEY).unwrap();
        assert_eq!(
            key.prove_at("alice", &binding, 1_700_000_000).unwrap(),
            token
        );
    }

    #[test]
    fn proof_rejects_wrong_curve_ambiguous_routes_and_invalid_lengths() {
        assert!(build_token(include_bytes!("../tests/fixtures/p256"), "alice", &[0; 32]).is_err());
        let parse = |token: &str| crate::parse_authorization(Some(&crate::bearer_header(token)));
        let max = build_token(P384_KEY, &"a".repeat(255), &[0; 32]).unwrap();
        assert!(matches!(parse(&max), Some(Credentials::Proof(_))));
        assert!(build_token(P384_KEY, &"a".repeat(256), &[0; 32]).is_err());
        assert!(parse("qpk~a.b.c").is_none());
        let mut bytes = BASE64_STANDARD
            .decode(max.strip_prefix(proof::PREFIX).unwrap())
            .unwrap();
        let rejected = |bytes: &[u8]| {
            assert!(parse(&format!("qpk~{}", BASE64_STANDARD.encode(bytes))).is_none())
        };
        for index in [0, 1] {
            bytes[index] = 2;
            rejected(&bytes);
            bytes[index] = 1;
        }
        rejected(&bytes[..bytes.len() - 1]);
        bytes.push(0);
        rejected(&bytes);
    }

    #[tokio::test]
    async fn p384_registry_binds_account_connection_signature_time_and_policy() {
        use crate::{Registry, UserPolicy, bearer_header};
        use std::time::{Duration, Instant};
        let floor = Duration::from_millis(5);
        let registry = |policy| {
            Registry::new(
                vec![Box::new(PubkeyBackend::new(keys_file_with(P384_PUBLIC)))],
                floor,
                policy,
            )
        };
        let reg = registry(UserPolicy::default());
        let binding = std::array::from_fn(|i| i as u8);
        let token = build_token(P384_KEY, "alice", &binding).unwrap();
        let header = bearer_header(&token);
        assert_eq!(
            reg.authenticate(Some(&header), &conn(binding)).await,
            Verdict::Allow {
                user: "alice".into(),
                expires_at: None,
            }
        );
        let denied = registry(UserPolicy {
            deny_users: vec!["alice".into()],
            ..Default::default()
        });
        let mutate = |index: usize| {
            let mut bytes = BASE64_STANDARD
                .decode(token.strip_prefix(proof::PREFIX).unwrap())
                .unwrap();
            bytes[index] ^= 1;
            bearer_header(&format!("qpk~{}", BASE64_STANDARD.encode(bytes)))
        };
        for (registry, credential, exporter) in [
            (&reg, mutate(3), binding),   // username, same authorized_keys
            (&reg, mutate(113), binding), // signature
            (&reg, mutate(0), binding),   // malformed version
            (&reg, bearer_header(VECTOR.trim()), binding), // valid but expired
            (&reg, header.clone(), [9; 32]),
            (&denied, header, binding),
        ] {
            let started = Instant::now();
            assert_eq!(
                registry
                    .authenticate(Some(&credential), &conn(exporter))
                    .await,
                Verdict::Deny
            );
            assert!(started.elapsed() >= floor);
        }
    }

    fn authorized_keys_with(pubkey: [u8; 32]) -> PathBuf {
        use ssh_key::public::{Ed25519PublicKey, KeyData};
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let ssh_pub = ssh_key::PublicKey::new(KeyData::Ed25519(Ed25519PublicKey(pubkey)), "test");
        // Unique per call: parallel tests must not clobber each other's file.
        let dir = std::env::temp_dir().join(format!(
            "quish-ak-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("authorized_keys");
        std::fs::write(&path, ssh_pub.to_openssh().unwrap()).unwrap();
        path
    }

    #[tokio::test]
    async fn valid_token_is_allowed() {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let pubkey = signing.verifying_key().to_bytes();
        let backend = PubkeyBackend::new(authorized_keys_with(pubkey));
        let binding = [3u8; 32];

        let b64 = sign_token(&signing, "alice", &binding, now_secs());
        let creds = Credentials::SignedToken(parse_token(&b64).unwrap());
        assert!(matches!(
            backend.authenticate(&conn(binding), &creds).await,
            Verdict::Allow { user, expires_at: None } if user == "alice"
        ));
    }

    #[tokio::test]
    async fn wrong_binding_is_denied() {
        // A token minted for one connection must not verify on another (replay).
        let signing = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let pubkey = signing.verifying_key().to_bytes();
        let backend = PubkeyBackend::new(authorized_keys_with(pubkey));

        let b64 = sign_token(&signing, "bob", &[1u8; 32], now_secs());
        let creds = Credentials::SignedToken(parse_token(&b64).unwrap());
        assert!(matches!(
            backend.authenticate(&conn([2u8; 32]), &creds).await,
            Verdict::Deny
        ));
    }

    #[tokio::test]
    async fn unauthorized_key_is_denied() {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]);
        // authorized_keys lists a *different* key.
        let other = ed25519_dalek::SigningKey::from_bytes(&[6u8; 32]);
        let backend = PubkeyBackend::new(authorized_keys_with(other.verifying_key().to_bytes()));
        let binding = [4u8; 32];

        let b64 = sign_token(&signing, "eve", &binding, now_secs());
        let creds = Credentials::SignedToken(parse_token(&b64).unwrap());
        assert!(matches!(
            backend.authenticate(&conn(binding), &creds).await,
            Verdict::Deny
        ));
    }

    // An OpenSSH ed25519 private key + its authorized_keys line for `build_token`.
    const TEST_OPENSSH_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\n\
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n\
QyNTUxOQAAACCICKPLeQiyQYZ/bpQyvnn5XIXQiUXY9nNnD5GQWsQLrQAAAJBJxtGBScbR\n\
gQAAAAtzc2gtZWQyNTUxOQAAACCICKPLeQiyQYZ/bpQyvnn5XIXQiUXY9nNnD5GQWsQLrQ\n\
AAAEBb/hbmL0QEfMX72P8ScsZvhOKZZ4a8yZ9GWUC7sgS8NIgIo8t5CLJBhn9ulDK+eflc\n\
hdCJRdj2c2cPkZBaxAutAAAAB2ZpeHR1cmUBAgMEBQY=\n\
-----END OPENSSH PRIVATE KEY-----\n";
    const TEST_OPENSSH_PUB: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIgIo8t5CLJBhn9ulDK+eflchdCJRdj2c2cPkZBaxAut fixture";

    #[tokio::test]
    async fn openssh_private_key_builds_a_valid_token() {
        let dir = std::env::temp_dir().join(format!("quish-bt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("authorized_keys");
        std::fs::write(&path, TEST_OPENSSH_PUB).unwrap();
        let backend = PubkeyBackend::new(path);
        let binding = [11u8; 32];

        let b64 = build_token(TEST_OPENSSH_KEY.as_bytes(), "dave", &binding).unwrap();
        let creds = Credentials::SignedToken(parse_token(&b64).unwrap());
        assert!(matches!(
            backend.authenticate(&conn(binding), &creds).await,
            Verdict::Allow { user, .. } if user == "dave"
        ));
    }

    // `generate_keypair` output round-trips through the real auth path: the
    // `.pub` line becomes an authorized_keys file and the PEM mints a token the
    // `PubkeyBackend` accepts.
    #[tokio::test]
    async fn generated_key_logs_in() {
        let (pem, pub_line) =
            generate_keypair("dave@testhost", KeyAlgorithm::Ed25519, None).unwrap();
        let dir = std::env::temp_dir().join(format!("quish-gk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("authorized_keys");
        std::fs::write(&path, pub_line.as_bytes()).unwrap();
        let backend = PubkeyBackend::new(path);
        let binding = [12u8; 32];

        let b64 = build_token(pem.as_bytes(), "dave", &binding).unwrap();
        let creds = Credentials::SignedToken(parse_token(&b64).unwrap());
        assert!(matches!(
            backend.authenticate(&conn(binding), &creds).await,
            Verdict::Allow { user, .. } if user == "dave"
        ));
    }

    const ALGORITHMS: [KeyAlgorithm; 3] = [
        KeyAlgorithm::MlDsa44Ed25519,
        KeyAlgorithm::P384,
        KeyAlgorithm::Ed25519,
    ];

    #[test]
    fn a_passphrase_locks_all_but_the_public_part() {
        for algorithm in ALGORITHMS {
            let (pem, public) = generate_keypair("me", algorithm, Some("correct")).unwrap();
            let public = ssh_key::PublicKey::from_openssh(&public).unwrap();
            assert_eq!(public.comment().as_str_lossy(), "me");
            let locked = Identity::from_openssh(pem.as_bytes()).unwrap();
            assert!(locked.is_locked());
            assert_eq!(
                locked.public().fingerprint(),
                fingerprint(public.key_data())
            );
            assert!(locked.prove("alice", &[1; 32]).is_err());
            for wrong in ["", "Correct"] {
                assert!(locked.unlock(wrong).unwrap().is_none(), "{wrong:?}");
            }
            let key = locked.unlock("correct").unwrap().unwrap();
            assert!(!key.is_locked());
            let expected = locked.public().fingerprint();
            assert_eq!(key.public().fingerprint(), expected);
            let proof = crate::bearer_header(&key.prove("alice", &[1; 32]).unwrap());
            assert!(is_proof_of(&proof, &expected, "alice", &[1; 32]));
        }
    }

    #[test]
    fn a_damaged_file_never_unlocks() {
        let (pem, _) = generate_keypair("me", KeyAlgorithm::Ed25519, Some("correct")).unwrap();
        assert!(Identity::from_openssh(&pem.as_bytes()[..pem.len() / 2]).is_err());
        let key = ssh_key::PrivateKey::from_openssh(pem.as_bytes()).unwrap();
        let mut bytes = key.to_bytes().unwrap();
        // Inside the private key, behind the check that a passphrase must pass.
        let index = bytes.len() - 40;
        bytes[index] ^= 1;
        let damaged = Identity::new(ssh_key::PrivateKey::from_bytes(&bytes).unwrap()).unwrap();
        assert!(!matches!(damaged.unlock("correct"), Ok(Some(_))));
    }

    /// An agent's ECDSA integers have no leading zeros, but the proof is fixed-width.
    #[test]
    fn short_ecdsa_integers_are_padded() {
        let key = Identity::from_openssh(P384_KEY).unwrap();
        for timestamp in 0.. {
            let unsigned = key.public.unsigned_at("alice", &[1; 32], timestamp);
            let unsigned = unsigned.unwrap();
            let signature = key.key.try_sign(unsigned.message()).unwrap();
            // Two length prefixes and two integers.
            if signature.as_bytes().len() >= 2 * (4 + 48) {
                continue;
            }
            let wire: Vec<u8> = signature.try_into().unwrap();
            let token = unsigned.with_wire_signature(&wire).unwrap();
            let proof = proof::Proof::parse(token.strip_prefix(proof::PREFIX).unwrap());
            assert!(proof.unwrap().verify(&[1; 32]));
            break;
        }
    }

    #[test]
    fn signatures_of_others_are_refused() {
        let wire = |pem: &str, message: &[u8]| -> Vec<u8> {
            let key = ssh_key::PrivateKey::from_openssh(pem).unwrap();
            key.try_sign(message).unwrap().try_into().unwrap()
        };
        let pems = ALGORITHMS.map(|algorithm| generate_keypair("me", algorithm, None).unwrap().0);
        for (i, pem) in pems.iter().enumerate() {
            let key = Identity::from_openssh(pem.as_bytes()).unwrap();
            let finish = |signature: &dyn Fn(&[u8]) -> Vec<u8>| {
                let unsigned = key.public.unsigned("alice", &[1; 32]).unwrap();
                let signature = signature(unsigned.message());
                unsigned.with_wire_signature(&signature)
            };
            assert!(finish(&|message| wire(pem, message)).is_ok());
            assert!(finish(&|_| wire(pem, b"something else")).is_err());
            let trailing = |message: &[u8]| [&wire(pem, message)[..], &[0]].concat();
            assert!(finish(&trailing).is_err());
            let (same_type, _) = generate_keypair("other", ALGORITHMS[i], None).unwrap();
            assert!(finish(&|message| wire(&same_type, message)).is_err());
            let other_type = &pems[(i + 1) % pems.len()];
            assert!(finish(&|message| wire(other_type, message)).is_err());
        }
    }

    #[test]
    fn a_key_file_is_told_by_its_contents() {
        let public = KeyFile::from_openssh(COMPOSITE_PUBLIC.as_bytes()).unwrap();
        assert!(matches!(public, KeyFile::Public(_)));
        let private = KeyFile::from_openssh(COMPOSITE_KEY).unwrap();
        assert!(matches!(private, KeyFile::Private(_)));
        assert_eq!(
            public.public().fingerprint(),
            private.public().fingerprint()
        );
        let latin1 = [TEST_OPENSSH_PUB.as_bytes(), b" caf\xe9\n"].concat();
        assert!(KeyFile::from_openssh(&latin1).is_ok());
        for unsupported in [&b""[..], include_bytes!("../tests/fixtures/p256")] {
            assert!(KeyFile::from_openssh(unsupported).is_err());
        }
    }

    #[test]
    fn a_proof_belongs_to_one_key_user_and_connection() {
        for algorithm in ALGORITHMS {
            let identity = || {
                let (pem, _) = generate_keypair("me", algorithm, None).unwrap();
                Identity::from_openssh(pem.as_bytes()).unwrap()
            };
            let (key, other) = (identity(), identity());
            let proof = crate::bearer_header(&key.prove("alice", &[1; 32]).unwrap());
            let is_proof = |key: &Identity, user, binding| {
                is_proof_of(&proof, &key.public().fingerprint(), user, binding)
            };
            assert!(is_proof(&key, "alice", &[1; 32]));
            assert!(!is_proof(&other, "alice", &[1; 32]));
            assert!(!is_proof(&key, "bob", &[1; 32]));
            assert!(!is_proof(&key, "alice", &[2; 32]));
        }
    }

    #[tokio::test]
    async fn stale_timestamp_is_denied() {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[8u8; 32]);
        let pubkey = signing.verifying_key().to_bytes();
        let backend = PubkeyBackend::new(authorized_keys_with(pubkey));
        let binding = [7u8; 32];

        let old = now_secs() - TIMESTAMP_WINDOW_SECS - 60;
        let b64 = sign_token(&signing, "carol", &binding, old);
        let creds = Credentials::SignedToken(parse_token(&b64).unwrap());
        assert!(matches!(
            backend.authenticate(&conn(binding), &creds).await,
            Verdict::Deny
        ));
    }

    // Write `content` to a fresh unique `authorized_keys` file and return its path.
    fn keys_file_with(content: impl AsRef<[u8]>) -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "quish-kf-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("authorized_keys");
        std::fs::write(&path, content).unwrap();
        path
    }

    fn openssh_line(pubkey: [u8; 32]) -> String {
        use ssh_key::public::{Ed25519PublicKey, KeyData};
        ssh_key::PublicKey::new(KeyData::Ed25519(Ed25519PublicKey(pubkey)), "test")
            .to_openssh()
            .unwrap()
    }

    #[tokio::test]
    async fn symlinked_authorized_keys_is_rejected() {
        // A valid key lives in `real_keys`; `authorized_keys` is a symlink to it.
        // O_NOFOLLOW must refuse to follow the final component → DENY, even though
        // the underlying key would otherwise authorize.
        let signing = ed25519_dalek::SigningKey::from_bytes(&[21u8; 32]);
        let pubkey = signing.verifying_key().to_bytes();
        let real = keys_file_with(openssh_line(pubkey));
        let link = real.with_file_name("symlinked_keys");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let backend = PubkeyBackend::new(link);
        let binding = [21u8; 32];
        let b64 = sign_token(&signing, "frank", &binding, now_secs());
        let creds = Credentials::SignedToken(parse_token(&b64).unwrap());
        assert!(matches!(
            backend.authenticate(&conn(binding), &creds).await,
            Verdict::Deny
        ));

        // Sanity: the very same key in a real (non-symlink) file authorizes, so the
        // DENY above is due to O_NOFOLLOW, not a malformed/mismatched key.
        let backend_real = PubkeyBackend::new(real);
        assert!(matches!(
            backend_real.authenticate(&conn(binding), &creds).await,
            Verdict::Allow { user, .. } if user == "frank"
        ));
    }

    #[tokio::test]
    async fn comment_in_another_encoding_does_not_disable_other_keys() {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[23u8; 32]);
        let line = openssh_line(signing.verifying_key().to_bytes());
        let binding = [23u8; 32];
        let token = sign_token(&signing, "heidi", &binding, now_secs());
        let creds = Credentials::SignedToken(parse_token(&token).unwrap());
        // "é" in Latin-1, on another line and in the key's own comment.
        for content in [
            [b"# caf\xe9\n", line.as_bytes()].concat(),
            [line.as_bytes(), b" caf\xe9\n"].concat(),
        ] {
            let backend = PubkeyBackend::new(keys_file_with(content));
            assert!(matches!(
                backend.authenticate(&conn(binding), &creds).await,
                Verdict::Allow { .. }
            ));
        }
    }

    #[tokio::test]
    async fn oversized_authorized_keys_is_bounded() {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[22u8; 32]);
        let pubkey = signing.verifying_key().to_bytes();
        let key_line = openssh_line(pubkey);
        let binding = [22u8; 32];
        let b64 = sign_token(&signing, "grace", &binding, now_secs());
        let creds = Credentials::SignedToken(parse_token(&b64).unwrap());

        // Pad past the cap with comment lines, then place the real key BEYOND it.
        // The bounded read stops before the key, so it is never seen → DENY.
        let mut big = String::new();
        while (big.len() as u64) <= MAX_AUTHORIZED_KEYS_BYTES {
            big.push_str("# padding padding padding padding padding padding\n");
        }
        big.push_str(&key_line);
        big.push('\n');
        let backend_big = PubkeyBackend::new(keys_file_with(&big));
        assert!(matches!(
            backend_big.authenticate(&conn(binding), &creds).await,
            Verdict::Deny
        ));

        // A small file with the same key (within the cap) still authorizes.
        let backend_small = PubkeyBackend::new(keys_file_with(&key_line));
        assert!(matches!(
            backend_small.authenticate(&conn(binding), &creds).await,
            Verdict::Allow { user, .. } if user == "grace"
        ));
    }
}
