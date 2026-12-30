//! A test identity provider: one Ed25519 key and hand-made tokens.

use std::path::PathBuf;

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signer, SigningKey};

/// The server config written by [`oidc_setup_with`] and every token must agree on these.
pub(super) const OIDC_ISS: &str = "https://issuer.example";
pub(super) const OIDC_AUD: &str = "quish";
pub(super) const OIDC_KID: &str = "k1";

/// Seconds since the Unix epoch, for `iat`/`exp` claims.
pub(super) fn oidc_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A compact EdDSA JWT, made by hand because the server's crypto provider
/// deliberately has no signer.
pub(super) fn mint_jwt(signing: &SigningKey, kid: &str, claims: &serde_json::Value) -> String {
    let encode = |bytes: &[u8]| BASE64_URL_SAFE_NO_PAD.encode(bytes);
    let header = serde_json::json!({"alg": "EdDSA", "typ": "JWT", "kid": kid});
    let header = encode(&serde_json::to_vec(&header).unwrap());
    let payload = encode(&serde_json::to_vec(claims).unwrap());
    let input = format!("{header}.{payload}");
    let signature = signing.sign(input.as_bytes());
    format!("{input}.{}", encode(&signature.to_bytes()))
}

/// A valid token for `sub` whose name claim is `name`.
pub(super) fn token_for(signing: &SigningKey, sub: &str, name: &str) -> String {
    let claims = serde_json::json!({
        "iss": OIDC_ISS,
        "aud": OIDC_AUD,
        "sub": sub,
        "preferred_username": name,
        "iat": oidc_now(),
        "exp": oidc_now() + 60,
    });
    mint_jwt(signing, OIDC_KID, &claims)
}

/// Write a JWKS file and a server config with an `[oidc]` table, which ends with
/// `extra`. Returns the config's path and the signing key. The server reads the
/// JWKS again on every attempt, so the files stay.
pub(super) fn oidc_setup_with(extra: &str) -> (PathBuf, SigningKey) {
    let dir = super::fresh_temp_dir("quish-oidc");
    let signing = SigningKey::from_bytes(&[7u8; 32]);
    let jwks = serde_json::json!({ "keys": [{
        "kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": OIDC_KID,
        "x": BASE64_URL_SAFE_NO_PAD.encode(signing.verifying_key().to_bytes()),
    }]});
    let jwks_path = dir.join("jwks.json");
    std::fs::write(&jwks_path, jwks.to_string()).unwrap();
    let config = dir.join("server.toml");
    std::fs::write(
        &config,
        format!(
            "[oidc]\nissuer = \"{OIDC_ISS}\"\naudience = \"{OIDC_AUD}\"\njwks_file = \"{}\"\n{extra}",
            jwks_path.display()
        ),
    )
    .unwrap();
    (config, signing)
}
