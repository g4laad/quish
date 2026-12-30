//! OIDC bearer auth backend.
//!
//! Validates a compact JWT (a `Bearer` value containing `.`, discriminated in
//! [`crate::parse_authorization`]) against an operator-provisioned **static JWKS
//! file** read from disk on every attempt. There is deliberately **no network
//! I/O**: the monitor never fetches keys or reaches an IdP (a JWKS fetcher
//! process is a recorded follow-up, out of this slice). The operator's map from
//! `sub` to account decides who a validated token logs in. Without a map, a
//! configured claim is the local username, verbatim.
//!
//! ## Crypto backend
//!
//! The custom EdDSA-only provider keeps strict Ed25519 verification in
//! `ed25519-dalek` without enabling a general-purpose JWT signing backend.
//! `jsonwebtoken` decodes the token and validates `exp`, `nbf`, `iss` and `aud`.
//! Only the configured issuer's pinned Ed25519 keys are eligible. The JWT
//! header can identify a pin but cannot enable another algorithm or key source.
//!
//! Anti-enumeration: every failure path returns a plain [`Verdict::Deny`] with
//! no distinct error and no claim values in logs; the registry's centralized,
//! constant-time-floored 401 does the rest.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Once;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, ensure};
use jsonwebtoken::crypto::{CryptoProvider, JwtSigner, JwtVerifier, KeyUtils};
use jsonwebtoken::errors::{Error as JwtError, ErrorKind};
use jsonwebtoken::jwk::{
    CommonParameters, EllipticCurve, KeyAlgorithm, KeyOperations, OctetKeyPairParameters,
    PublicKeyUse,
};
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Validation, decode, decode_header, get_current_timestamp,
    signature,
};

use crate::{AuthBackend, ConnInfo, Credentials, Verdict};

/// Default claim mapped to the local username.
pub const DEFAULT_USER_CLAIM: &str = "preferred_username";
/// Default maximum accepted age (seconds) of a token, measured from `iat`.
pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 300;

// --- custom EdDSA-only crypto provider ------------------------------------

/// Verifies an Ed25519 JWT signature with `ed25519-dalek`. Wraps the public key
/// recovered from the OKP JWK.
struct EdVerifier(ed25519_dalek::VerifyingKey);

impl signature::Verifier<Vec<u8>> for EdVerifier {
    fn verify(&self, msg: &[u8], sig: &Vec<u8>) -> Result<(), signature::Error> {
        let sig = ed25519_dalek::Signature::from_slice(sig)?;
        self.0.verify_strict(msg, &sig)
    }
}

impl JwtVerifier for EdVerifier {
    fn algorithm(&self) -> Algorithm {
        Algorithm::EdDSA
    }
}

fn verifier_factory(
    alg: &Algorithm,
    key: &DecodingKey,
) -> jsonwebtoken::errors::Result<Box<dyn JwtVerifier>> {
    if *alg != Algorithm::EdDSA {
        return Err(JwtError::from(ErrorKind::InvalidAlgorithm));
    }
    Ok(Box::new(EdVerifier(verifying_key(key)?)))
}

fn verifying_key(key: &DecodingKey) -> jsonwebtoken::errors::Result<ed25519_dalek::VerifyingKey> {
    let raw = key
        .try_get_as_bytes()?
        .try_into()
        .map_err(|_| JwtError::from(ErrorKind::InvalidEddsaKey))?;
    ed25519_dalek::VerifyingKey::from_bytes(raw)
        .map_err(|_| JwtError::from(ErrorKind::InvalidEddsaKey))
}

fn signer_factory(
    _alg: &Algorithm,
    _key: &EncodingKey,
) -> jsonwebtoken::errors::Result<Box<dyn JwtSigner>> {
    // The server only ever verifies OIDC tokens; signing is never wired.
    Err(JwtError::from(ErrorKind::InvalidAlgorithm))
}

static PROVIDER: CryptoProvider = CryptoProvider {
    signer_factory,
    verifier_factory,
    // We never process RSA/EC JWKs or thumbprints, so the JWK utils stay unused.
    key_utils: KeyUtils::new_unimplemented(),
};

/// Install our provider process-wide, exactly once. Must run before the first
/// `jsonwebtoken` decode so its `OnceLock` default is never initialized from the
/// (absent) crate-feature provider.
fn ensure_provider() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let _ = PROVIDER.install_default();
    });
}

// --- config + backend -----------------------------------------------------

/// OIDC backend configuration. Mirrored by a serde struct in `quish-server`.
#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// Required `iss` claim value.
    pub issuer: String,
    /// Required `aud` claim value.
    pub audience: String,
    /// Path to a static JWKS document (JSON), re-read on each attempt.
    pub jwks_file: PathBuf,
    /// Local account for each `sub` claim. If set, no other token logs in and
    /// `user_claim` is ignored: only `sub` is stable and unique for an issuer.
    pub users: Option<HashMap<String, String>>,
    /// Claim whose value becomes the local username (verbatim). Default
    /// [`DEFAULT_USER_CLAIM`].
    pub user_claim: String,
    /// Maximum age in seconds, checked against the required `iat` claim.
    /// Default [`DEFAULT_MAX_TOKEN_AGE_SECS`].
    pub max_token_age_secs: u64,
}

#[derive(serde::Deserialize)]
struct PinnedJwks {
    keys: Vec<PinnedKey>,
}

#[derive(serde::Deserialize)]
struct PinnedKey {
    #[serde(flatten)]
    common: CommonParameters,
    #[serde(flatten)]
    okp: OctetKeyPairParameters,
    // The standard public JWK parser silently ignores private key material.
    d: Option<serde::de::IgnoredAny>,
}

impl OidcConfig {
    /// Check the issuer policy and every pinned public key before serving logins.
    /// No keys are cached: replacement inventories take effect on the next attempt.
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(!self.issuer.trim().is_empty(), "OIDC issuer is blank");
        ensure!(!self.audience.trim().is_empty(), "OIDC audience is blank");
        ensure!(
            !self.user_claim.trim().is_empty(),
            "OIDC user_claim is blank"
        );
        if let Some(users) = &self.users {
            ensure!(!users.is_empty(), "the OIDC users map is empty");
            ensure!(
                users
                    .iter()
                    .all(|(sub, user)| !sub.trim().is_empty() && !user.trim().is_empty()),
                "the OIDC users map has a blank sub or account"
            );
        }
        ensure!(
            self.max_token_age_secs > 0,
            "OIDC max_token_age_secs is zero"
        );
        self.read_keys()?;
        Ok(())
    }

    fn read_keys(&self) -> anyhow::Result<HashMap<Option<String>, DecodingKey>> {
        let bytes = std::fs::read(&self.jwks_file).context("cannot read OIDC JWKS")?;
        let jwks: PinnedJwks = serde_json::from_slice(&bytes).context("invalid OIDC OKP JWKS")?;
        let count = jwks.keys.len();
        ensure!(count > 0, "empty OIDC JWKS");
        let mut keys = HashMap::with_capacity(count);
        for pin in jwks.keys {
            ensure!(pin.d.is_none(), "OIDC JWKS contains private key material");
            ensure!(
                pin.okp.curve == EllipticCurve::Ed25519,
                "OIDC JWKS requires Ed25519 keys"
            );
            ensure!(
                matches!(pin.common.key_algorithm, None | Some(KeyAlgorithm::EdDSA))
                    && matches!(
                        pin.common.public_key_use,
                        None | Some(PublicKeyUse::Signature)
                    )
                    && matches!(
                        pin.common.key_operations.as_deref(),
                        None | Some([KeyOperations::Verify])
                    ),
                "OIDC JWKS key metadata must permit only EdDSA verification"
            );
            let kid = pin.common.key_id;
            ensure!(
                match &kid {
                    Some(id) => !id.trim().is_empty(),
                    None => count == 1,
                },
                "OIDC JWKS needs a nonblank kid for each key during rotation"
            );
            let key = DecodingKey::from_ed_components(&pin.okp.x).context("invalid OIDC JWKS x")?;
            let vk = verifying_key(&key).context("invalid Ed25519 public key in OIDC JWKS")?;
            ensure!(!vk.is_weak(), "weak Ed25519 public key in OIDC JWKS");
            ensure!(keys.insert(kid, key).is_none(), "duplicate OIDC JWKS kid");
        }
        Ok(keys)
    }
}

/// Verifies OIDC JWTs against a static JWKS file. See the module docs.
#[derive(Debug)]
pub struct OidcBackend {
    cfg: OidcConfig,
    validation: Validation,
}

impl OidcBackend {
    pub fn new(cfg: OidcConfig) -> Self {
        ensure_provider();
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[cfg.issuer.as_str()]);
        validation.set_audience(&[cfg.audience.as_str()]);
        validation.validate_nbf = true;
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        Self { cfg, validation }
    }

    /// Return the mapped username and exclusive expiry from the verified JWT.
    /// Every rejection is a plain `None` — the caller maps it to `Verdict::Deny`
    /// so no failure cause is ever distinguishable.
    fn verify(&self, token: &str) -> Option<(String, SystemTime)> {
        let header = decode_header(token).ok()?;
        if header.alg != Algorithm::EdDSA {
            return None;
        }
        let keys = self.cfg.read_keys().ok()?;
        let key = if header.kid.is_none() && keys.len() == 1 {
            keys.values().next()?
        } else {
            keys.get(&header.kid)?
        };

        let mut claims = decode::<serde_json::Value>(token, key, &self.validation)
            .ok()?
            .claims;
        // jsonwebtoken also accepts an issuer array; OIDC requires a single issuer.
        claims.get("iss")?.as_str()?;

        // `exp` is a hard limit even within jsonwebtoken's clock-skew leeway.
        // `iat` is a separate freshness check at login, not a reuse deadline.
        let exp = claims.get("exp")?.as_u64()?;
        let iat = claims.get("iat")?.as_u64()?;
        let now = get_current_timestamp();
        if exp <= now
            || iat > now.saturating_add(self.validation.leeway)
            || now.saturating_sub(iat) > self.cfg.max_token_age_secs
        {
            return None;
        }

        let expires_at = UNIX_EPOCH.checked_add(Duration::from_secs(exp))?;
        if let Some(users) = &self.cfg.users {
            let user = users.get(claims.get("sub")?.as_str()?)?;
            return Some((user.clone(), expires_at));
        }
        let serde_json::Value::String(user) = claims.get_mut(&self.cfg.user_claim)?.take() else {
            return None;
        };
        if user.is_empty() {
            return None;
        }
        Some((user, expires_at))
    }
}

#[async_trait::async_trait]
impl AuthBackend for OidcBackend {
    fn name(&self) -> &'static str {
        "oidc"
    }

    fn supports(&self, creds: &Credentials) -> bool {
        matches!(creds, Credentials::Jwt(_))
    }

    async fn authenticate(&self, _conn: &ConnInfo, creds: &Credentials) -> Verdict {
        let Credentials::Jwt(token) = creds else {
            return Verdict::Deny;
        };
        match self.verify(token) {
            Some((user, expires_at)) => Verdict::Allow {
                user,
                expires_at: Some(expires_at),
            },
            None => Verdict::Deny,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine};
    use ed25519_dalek::{Signer, SigningKey};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn conn() -> ConnInfo {
        ConnInfo {
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
            channel_binding: [0u8; 32],
            challenge: None,
        }
    }

    fn b64url(bytes: &[u8]) -> String {
        BASE64_URL_SAFE_NO_PAD.encode(bytes)
    }

    /// A signing key plus its single-key JWKS document (OKP JWK) written to disk.
    struct TestIdp {
        signing: SigningKey,
        jwks_path: PathBuf,
    }

    fn pin(signing: &SigningKey, kid: &str) -> serde_json::Value {
        serde_json::json!({
            "kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA",
            "kid": kid, "x": b64url(signing.verifying_key().as_bytes()),
        })
    }

    impl TestIdp {
        fn publish(&self, keys: &[serde_json::Value]) {
            let bytes = serde_json::to_vec(&serde_json::json!({ "keys": keys })).unwrap();
            std::fs::write(&self.jwks_path, bytes).unwrap();
        }
    }

    fn idp(kid: &str) -> TestIdp {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        // Unique per call so a test that rewrites its JWKS (e.g. the garbage-file
        // case) can't race a sibling reading the same path under parallel runs.
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "quish-oidc-test-{}-{kid}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let jwks_path = dir.join("jwks.json");
        let idp = TestIdp { signing, jwks_path };
        idp.publish(&[pin(&idp.signing, kid)]);
        idp
    }

    fn cfg_for(idp: &TestIdp) -> OidcConfig {
        OidcConfig {
            issuer: "https://issuer.example".into(),
            audience: "quish".into(),
            jwks_file: idp.jwks_path.clone(),
            users: None,
            user_claim: DEFAULT_USER_CLAIM.into(),
            max_token_age_secs: DEFAULT_MAX_TOKEN_AGE_SECS,
        }
    }

    /// Mint a compact JWT signed by `signing`. Kept deliberately hand-rolled so
    /// the tests do not depend on a `jsonwebtoken` signing backend.
    fn mint(signing: &SigningKey, kid: Option<&str>, claims: &serde_json::Value) -> String {
        let header = match kid {
            Some(k) => serde_json::json!({"alg": "EdDSA", "typ": "JWT", "kid": k}),
            None => serde_json::json!({"alg": "EdDSA", "typ": "JWT"}),
        };
        sign_token(signing, &header, claims)
    }

    fn sign_token(
        signing: &SigningKey,
        header: &serde_json::Value,
        claims: &serde_json::Value,
    ) -> String {
        let h = b64url(&serde_json::to_vec(header).unwrap());
        let p = b64url(&serde_json::to_vec(claims).unwrap());
        let signing_input = format!("{h}.{p}");
        let sig = signing.sign(signing_input.as_bytes());
        format!("{h}.{p}.{}", b64url(&sig.to_bytes()))
    }

    fn now() -> u64 {
        get_current_timestamp()
    }

    fn valid_claims() -> serde_json::Value {
        serde_json::json!({
            "iss": "https://issuer.example",
            "aud": "quish",
            "sub": "abc",
            "preferred_username": "alice",
            "iat": now(),
            "exp": now() + 60,
        })
    }

    fn expiry(claims: &serde_json::Value) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(claims["exp"].as_u64().unwrap())
    }

    async fn verdict(cfg: OidcConfig, token: &str) -> Verdict {
        OidcBackend::new(cfg)
            .authenticate(&conn(), &Credentials::Jwt(token.to_string()))
            .await
    }

    #[tokio::test]
    async fn registry_returns_mapped_user_and_verified_expiry() {
        let idp = idp("k1");
        let mut claims = valid_claims();
        claims["exp"] = serde_json::json!(now() + 3600);
        let token = mint(&idp.signing, Some("k1"), &claims);
        let registry = crate::Registry::new(
            vec![Box::new(OidcBackend::new(cfg_for(&idp)))],
            Duration::ZERO,
            Default::default(),
        );
        let header = crate::bearer_header(&token);
        assert_eq!(
            registry.verdict(Some(&header), &conn()).await,
            Verdict::Allow {
                user: "alice".into(),
                expires_at: Some(expiry(&claims)),
            }
        );
    }

    fn mapped(idp: &TestIdp, users: &[(&str, &str)]) -> OidcConfig {
        let users = users.iter().map(|&(sub, user)| (sub.into(), user.into()));
        OidcConfig {
            users: Some(users.collect()),
            ..cfg_for(idp)
        }
    }

    #[tokio::test]
    async fn map_decides_by_exact_sub_and_ignores_the_name_claim() {
        let idp = idp("k1");
        let login = async |change: &dyn Fn(&mut serde_json::Value)| {
            let mut claims = valid_claims();
            claims["preferred_username"] = "root".into();
            change(&mut claims);
            let token = mint(&idp.signing, Some("k1"), &claims);
            match verdict(mapped(&idp, &[("abc", "bob"), ("ab", "eve")]), &token).await {
                Verdict::Allow { user, .. } => Some(user),
                _ => None,
            }
        };
        assert_eq!(login(&|_| {}).await.as_deref(), Some("bob"));
        let nameless = login(&|claims| {
            claims.as_object_mut().unwrap().remove("preferred_username");
        });
        assert_eq!(nameless.await.as_deref(), Some("bob"));
        for sub in [
            serde_json::json!("other"),
            serde_json::json!("bob"),
            serde_json::json!("ABC"),
            serde_json::json!(" abc"),
            serde_json::json!(""),
            serde_json::json!(["abc"]),
            serde_json::json!(null),
        ] {
            let refused = login(&|claims| claims["sub"] = sub.clone()).await;
            assert_eq!(refused, None, "{sub}");
        }
        let missing = login(&|claims| {
            claims.as_object_mut().unwrap().remove("sub");
        });
        assert_eq!(missing.await, None);
    }

    #[tokio::test]
    async fn denied_user_stays_denied_when_mapped() {
        let idp = idp("k1");
        let registry = crate::Registry::new(
            vec![Box::new(OidcBackend::new(mapped(&idp, &[("abc", "bob")])))],
            Duration::ZERO,
            crate::UserPolicy {
                deny_users: vec!["bob".into()],
                ..Default::default()
            },
        );
        let token = crate::bearer_header(&mint(&idp.signing, Some("k1"), &valid_claims()));
        assert_eq!(registry.verdict(Some(&token), &conn()).await, Verdict::Deny);
    }

    #[test]
    fn empty_or_blank_map_is_refused() {
        let idp = idp("k1");
        assert!(mapped(&idp, &[("abc", "bob")]).validate().is_ok());
        for users in [&[][..], &[(" ", "bob")], &[("abc", "")]] {
            assert!(mapped(&idp, users).validate().is_err(), "{users:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn totp_cannot_refresh_or_outlive_the_verified_token() {
        use crate::totp::{Secret, TotpBackend, Verifier, current_code};
        use crate::{ChallengeResponse, Registry, bearer_header};

        const SECRET: &[u8] = b"12345678901234567890";
        let idp = idp("k1");
        let registry = Registry::new(
            vec![Box::new(TotpBackend::new(
                Box::new(OidcBackend::new(cfg_for(&idp))),
                Verifier::new(|_| Some(Secret::sha1(SECRET.to_vec()))),
            ))],
            Duration::from_millis(500),
            Default::default(),
        );
        let claims = valid_claims();
        let initial = bearer_header(&mint(&idp.signing, None, &claims));
        let mut later = valid_claims();
        later["exp"] = serde_json::json!(now() + 3600);
        later["preferred_username"] = serde_json::json!("bob");
        let replacement = bearer_header(&mint(&idp.signing, None, &later));
        let mut login = conn();
        let Verdict::Challenge { state, .. } = registry.verdict(Some(&initial), &login).await
        else {
            panic!("expected TOTP challenge");
        };

        // Simulate expiry while the user was answering the prompt. A later JWT
        // on the follow-up must neither revive the login nor burn the code.
        let code = format!("{:06}", current_code(SECRET));
        let mut expired = state.clone();
        expired.expires_at = Some(UNIX_EPOCH);
        login.challenge = Some(ChallengeResponse::new(expired, vec![code.clone()]));
        let start = tokio::time::Instant::now();
        assert_eq!(
            registry.authenticate(Some(&replacement), &login).await,
            Verdict::Deny
        );
        assert_eq!(start.elapsed(), registry.fail_delay());

        login.challenge = Some(ChallengeResponse::new(state, vec![code]));
        assert_eq!(
            registry.verdict(Some(&replacement), &login).await,
            Verdict::Allow {
                user: "alice".into(),
                expires_at: Some(expiry(&claims)),
            }
        );
    }

    #[tokio::test]
    async fn composite_minimum_blocks_valid_jwt_for_mapped_user() {
        let idp = idp("k1");
        let token = mint(&idp.signing, Some("k1"), &valid_claims());
        let registry = crate::Registry::new(
            vec![Box::new(OidcBackend::new(cfg_for(&idp)))],
            std::time::Duration::ZERO,
            crate::UserPolicy {
                require_composite_users: vec!["alice".into()],
                ..Default::default()
            },
        );
        let header = crate::bearer_header(&token);
        assert_eq!(
            registry.verdict(Some(&header), &conn()).await,
            Verdict::Deny
        );
    }

    #[tokio::test]
    async fn no_kid_single_key_allows() {
        let idp = idp("k1");
        // Header carries no `kid`; the sole JWKS key must still be selected.
        let claims = valid_claims();
        let token = mint(&idp.signing, None, &claims);
        assert_eq!(
            verdict(cfg_for(&idp), &token).await,
            Verdict::Allow {
                user: "alice".into(),
                expires_at: Some(expiry(&claims)),
            }
        );
    }

    #[test]
    fn rotation_requires_unambiguous_kid_and_retires_old_key_live() {
        let idp = idp("old");
        let next = SigningKey::from_bytes(&[9u8; 32]);
        let cfg = cfg_for(&idp);
        cfg.validate().unwrap();
        let backend = OidcBackend::new(cfg);
        let claims = valid_claims();
        let expected = Some(("alice".into(), expiry(&claims)));
        let old = mint(&idp.signing, Some("old"), &claims);
        let new = mint(&next, Some("next"), &claims);
        assert_eq!(backend.verify(&old), expected);
        assert_eq!(backend.verify(&new), None);

        idp.publish(&[pin(&idp.signing, "old"), pin(&next, "next")]);
        backend.cfg.validate().unwrap();
        assert_eq!(backend.verify(&old), expected);
        assert_eq!(backend.verify(&new), expected);
        assert_eq!(backend.verify(&mint(&next, None, &claims)), None);
        assert_eq!(backend.verify(&mint(&next, Some("old"), &claims)), None);

        idp.publish(&[pin(&next, "next")]);
        assert_eq!(backend.verify(&old), None);
        assert_eq!(backend.verify(&new), expected);
    }

    #[test]
    fn invalid_replacement_rejects_even_a_token_matching_the_first_pin() {
        let idp = idp("k1");
        let backend = OidcBackend::new(cfg_for(&idp));
        let token = mint(&idp.signing, Some("k1"), &valid_claims());
        let next = SigningKey::from_bytes(&[9u8; 32]);
        let mut unnamed = pin(&next, "k2");
        unnamed.as_object_mut().unwrap().remove("kid");
        let mut weak = pin(&next, "k2");
        weak["x"] = serde_json::json!(b64url(&[0; 32]));
        let mut truncated = pin(&next, "k2");
        truncated["x"] = serde_json::json!(b64url(&[0; 31]));
        assert!(backend.verify(&token).is_some());
        for second in [pin(&next, "k1"), pin(&next, " "), unnamed, weak, truncated] {
            idp.publish(&[pin(&idp.signing, "k1"), second]);
            assert!(backend.cfg.validate().is_err());
            assert_eq!(backend.verify(&token), None);
        }
    }

    #[test]
    fn pins_require_public_ed25519_verification_keys() {
        let idp = idp("k1");
        let backend = OidcBackend::new(cfg_for(&idp));
        let token = mint(&idp.signing, Some("k1"), &valid_claims());
        let mut overlong = idp.signing.verifying_key().to_bytes().to_vec();
        overlong.push(0);
        for (field, value) in [
            ("kty", serde_json::json!("EC")),
            ("crv", serde_json::json!("P-256")),
            ("alg", serde_json::json!("RS256")),
            ("use", serde_json::json!("enc")),
            ("key_ops", serde_json::json!(["sign"])),
            ("key_ops", serde_json::json!(["verify", "encrypt"])),
            ("d", serde_json::json!("private")),
            ("x", serde_json::json!(b64url(&overlong))),
            ("x", serde_json::json!(b64url(&[0; 32]))),
        ] {
            let mut key = pin(&idp.signing, "k1");
            key[field] = value;
            idp.publish(&[key]);
            assert!(backend.cfg.validate().is_err(), "{field}");
            assert_eq!(backend.verify(&token), None, "{field}");
        }
    }

    #[test]
    fn sole_pin_accepts_optional_metadata_and_explicit_verify_operation() {
        let idp = idp("k1");
        let mut key = pin(&idp.signing, "k1");
        for field in ["kid", "use", "alg"] {
            key.as_object_mut().unwrap().remove(field);
        }
        key["key_ops"] = serde_json::json!(["verify"]);
        idp.publish(&[key]);
        let cfg = cfg_for(&idp);
        cfg.validate().unwrap();
        let claims = valid_claims();
        let token = mint(&idp.signing, None, &claims);
        assert_eq!(
            OidcBackend::new(cfg).verify(&token),
            Some(("alice".into(), expiry(&claims)))
        );
    }

    #[tokio::test]
    async fn wrong_algorithm_denies_even_with_valid_ed25519_signature() {
        let idp = idp("k1");
        let header = serde_json::json!({"alg": "HS256", "kid": "k1"});
        let token = sign_token(&idp.signing, &header, &valid_claims());
        assert_eq!(verdict(cfg_for(&idp), &token).await, Verdict::Deny);
    }

    #[tokio::test]
    async fn unknown_critical_header_denies_even_with_valid_signature() {
        let idp = idp("k1");
        let header = serde_json::json!({
            "alg": "EdDSA", "kid": "k1", "crit": ["custom"], "custom": true
        });
        let token = sign_token(&idp.signing, &header, &valid_claims());
        assert_eq!(verdict(cfg_for(&idp), &token).await, Verdict::Deny);
    }

    #[tokio::test]
    async fn multiple_issuers_deny_even_when_one_matches() {
        let idp = idp("k1");
        let mut claims = valid_claims();
        claims["iss"] = serde_json::json!(["https://issuer.example", "https://evil.example"]);
        let token = mint(&idp.signing, Some("k1"), &claims);
        assert_eq!(verdict(cfg_for(&idp), &token).await, Verdict::Deny);
    }

    #[tokio::test]
    async fn wrong_issuer_denies() {
        let idp = idp("k1");
        let mut claims = valid_claims();
        claims["iss"] = serde_json::json!("https://evil.example");
        let token = mint(&idp.signing, Some("k1"), &claims);
        assert_eq!(verdict(cfg_for(&idp), &token).await, Verdict::Deny);
    }

    #[tokio::test]
    async fn wrong_audience_denies() {
        let idp = idp("k1");
        let mut claims = valid_claims();
        claims["aud"] = serde_json::json!("someone-else");
        let token = mint(&idp.signing, Some("k1"), &claims);
        assert_eq!(verdict(cfg_for(&idp), &token).await, Verdict::Deny);
    }

    #[tokio::test]
    async fn expiry_is_exclusive_without_leeway_and_must_be_representable() {
        let idp = idp("k1");
        let mut claims = valid_claims();
        claims["iat"] = serde_json::json!(now() - 120);
        for exp in [now(), now() - 1, now() - 90, u64::MAX] {
            claims["exp"] = serde_json::json!(exp);
            let token = mint(&idp.signing, Some("k1"), &claims);
            assert_eq!(verdict(cfg_for(&idp), &token).await, Verdict::Deny, "{exp}");
        }
    }

    #[tokio::test]
    async fn stale_iat_beyond_max_age_denies() {
        let idp = idp("k1");
        // Not yet expired, but minted long ago -> fails max_token_age_secs.
        let mut claims = valid_claims();
        claims["iat"] = serde_json::json!(now() - 10_000);
        claims["exp"] = serde_json::json!(now() + 3600);
        let token = mint(&idp.signing, Some("k1"), &claims);
        assert_eq!(verdict(cfg_for(&idp), &token).await, Verdict::Deny);
    }

    #[test]
    fn missing_malformed_or_future_iat_cannot_bypass_age_bound() {
        let idp = idp("k1");
        let backend = OidcBackend::new(cfg_for(&idp));
        let mut claims = valid_claims();
        claims.as_object_mut().unwrap().remove("iat");
        assert_eq!(backend.verify(&mint(&idp.signing, None, &claims)), None);
        for iat in [serde_json::json!("bad"), serde_json::json!(now() + 3600)] {
            claims["iat"] = iat;
            assert_eq!(backend.verify(&mint(&idp.signing, None, &claims)), None);
        }
    }

    #[tokio::test]
    async fn unknown_kid_denies() {
        let idp = idp("k1");
        let token = mint(&idp.signing, Some("does-not-exist"), &valid_claims());
        assert_eq!(verdict(cfg_for(&idp), &token).await, Verdict::Deny);
    }

    #[tokio::test]
    async fn garbage_jwks_file_denies() {
        let idp = idp("k1");
        let token = mint(&idp.signing, Some("k1"), &valid_claims());
        std::fs::write(&idp.jwks_path, b"not json at all").unwrap();
        assert_eq!(verdict(cfg_for(&idp), &token).await, Verdict::Deny);
    }

    #[tokio::test]
    async fn missing_user_claim_denies() {
        let idp = idp("k1");
        let mut claims = valid_claims();
        claims.as_object_mut().unwrap().remove("preferred_username");
        let token = mint(&idp.signing, Some("k1"), &claims);
        assert_eq!(verdict(cfg_for(&idp), &token).await, Verdict::Deny);
    }

    #[tokio::test]
    async fn empty_user_claim_denies() {
        let idp = idp("k1");
        let mut claims = valid_claims();
        claims["preferred_username"] = serde_json::json!("");
        let token = mint(&idp.signing, Some("k1"), &claims);
        assert_eq!(verdict(cfg_for(&idp), &token).await, Verdict::Deny);
    }

    #[tokio::test]
    async fn wrong_key_signature_denies() {
        // Token signed by a *different* key than the JWKS advertises.
        let idp = idp("k1");
        let other = SigningKey::from_bytes(&[9u8; 32]);
        let token = mint(&other, Some("k1"), &valid_claims());
        assert_eq!(verdict(cfg_for(&idp), &token).await, Verdict::Deny);
    }
}
