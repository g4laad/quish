//! Host key persistence and authentication backend configuration.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use nix::unistd::User;
use quish_auth::pubkey::PubkeyBackend;
use quish_auth::{AuthBackend, Registry};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tracing::{info, warn};

/// Load the persisted host key + cert (DER), or generate and persist a fresh
/// pair. Ephemeral (new each start) when `path` is `None`.
pub(super) fn host_identity(
    path: Option<&Path>,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let Some(path) = path else {
        warn!("no --host-key: using an ephemeral host key (fingerprint changes each restart)");
        let (cert, key, _) = generate_identity()?;
        return Ok((cert, key));
    };

    let cert_path = path.with_extension("crt");
    if path.exists() && cert_path.exists() {
        let key = std::fs::read(path).context("reading host key")?;
        let cert = std::fs::read(&cert_path).context("reading host cert")?;
        return Ok((
            CertificateDer::from(cert),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        ));
    }

    let (cert, key, key_bytes) = generate_identity()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    std::fs::write(path, &key_bytes).context("writing host key")?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    std::fs::write(&cert_path, cert.as_ref()).context("writing host cert")?;
    info!(path = %path.display(), "generated + persisted host key");
    Ok((cert, key))
}

fn generate_identity() -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>, Vec<u8>)> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .context("generating host cert")?;
    let cert_der = cert.cert.der().clone();
    let key_bytes = cert.signing_key.serialize_der();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes.clone()));
    Ok((cert_der, key_der, key_bytes))
}

pub(super) fn build_registry(
    totp: bool,
    policy: quish_auth::UserPolicy,
    oidc: Option<quish_auth::oidc::OidcConfig>,
) -> Arc<Registry> {
    let pubkey: Box<dyn AuthBackend> =
        Box::new(PubkeyBackend::with_resolver(Box::new(per_user_keys)));
    #[cfg(feature = "pam")]
    let mut backends = {
        // With TOTP enabled, wrap PAM as the FIRST factor and require a per-user
        // TOTP code as the second (always-challenge — a bogus user is challenged
        // identically). Otherwise PAM stays single-shot. One vec entry either way.
        let password: Box<dyn AuthBackend> = if totp {
            Box::new(quish_auth::totp::TotpBackend::new(
                Box::new(quish_auth::pam::PamBackend),
                Box::new(per_user_totp_secret),
            ))
        } else {
            Box::new(quish_auth::pam::PamBackend)
        };
        vec![pubkey, password]
    };
    #[cfg(not(feature = "pam"))]
    let mut backends = {
        if totp {
            warn!(
                "totp is enabled but this build lacks the `pam` feature; there is \
                 no password first factor, so the TOTP backend is not wired"
            );
        }
        vec![pubkey]
    };
    if let Some(oidc) = oidc {
        backends.push(Box::new(quish_auth::oidc::OidcBackend::new(oidc)));
    }
    Arc::new(Registry::new(backends, crate::FAIL_DELAY, policy))
}

/// Resolve a user's `~/.config/quish/authorized_keys` (root reads any home).
fn per_user_keys(user: &str) -> Option<PathBuf> {
    let u = User::from_name(user).ok()??;
    Some(u.dir.join(".config/quish/authorized_keys"))
}

/// Resolve a user's TOTP shared secret from `~/.config/quish/totp` (base32,
/// RFC 4648; root reads any home). `None` if the user/file is absent or the
/// contents aren't valid base32. Only used under the `pam` feature (the first
/// factor); gated so a no-PAM build doesn't carry a dead helper.
#[cfg(feature = "pam")]
fn per_user_totp_secret(user: &str) -> Option<Vec<u8>> {
    let u = User::from_name(user).ok()??;
    let text = std::fs::read_to_string(u.dir.join(".config/quish/totp")).ok()?;
    quish_auth::totp::decode_base32_secret(&text)
}
