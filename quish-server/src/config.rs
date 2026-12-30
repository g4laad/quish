//! Optional TOML config file (see `dist/server.toml`). Every field is optional;
//! precedence is CLI flag → config file → built-in default.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub listen: Option<SocketAddr>,
    pub path: Option<String>,
    pub privsep_user: Option<String>,
    pub privsep_dir: Option<String>,
    pub host_key: Option<PathBuf>,
    pub max_auth_fails: Option<u32>,
    pub admission_lifetime_secs: Option<std::num::NonZeroU32>,
    /// Connections without a login from one IPv4 address or IPv6 /64.
    pub max_pending_per_source: Option<u32>,
    /// Connections without a login from one IPv6 /48.
    pub max_pending_per_site: Option<u32>,
    /// Connections without a login in total. New ones are refused at random from
    /// a quarter of it.
    pub max_pending: Option<u32>,
    /// Logged-in connections of one account (privsep mode only).
    pub max_connections_per_user: Option<u32>,
    /// Enable local (`-L`) TCP port forwarding. OFF by default; set `true` to
    /// allow it. When enabled, forwarding is loopback-only — the server connects
    /// only to `127.0.0.0/8` / `::1`, so a forward channel cannot pivot to other
    /// hosts. Overridden by the `--allow-forward` CLI flag. Takes effect in both
    /// dev and privsep (daemon) modes.
    pub allow_forward: Option<bool>,
    /// Enable remote (`-R`) TCP port forwarding. OFF by default; set `true` to
    /// allow it. When enabled, the server binds a loopback-only listener
    /// (`127.0.0.0/8` / `::1`, port >= 1024) and forwards each inbound connection
    /// back to the client, which dials the client-side target — so a remote
    /// forward cannot expose a service to non-loopback peers. Overridden by the
    /// `--allow-remote-forward` CLI flag. Takes effect in both dev and privsep
    /// (daemon) modes.
    pub allow_remote_forward: Option<bool>,
    /// Disable the worker's seccomp-bpf syscall filter (privsep mode only). OFF
    /// by default (`false` = the filter is enforcing). An escape hatch for a
    /// kernel/glibc/tokio version where the allowlist starts SIGSYS-killing the
    /// worker; the real fix is re-auditing the allowlist. Overridden by the
    /// `--no-seccomp` CLI flag. No effect in dev mode (which does no privilege
    /// drop and installs no filter).
    pub no_seccomp: Option<bool>,
    /// Require a per-user TOTP second factor (privsep mode). Reads each user's
    /// base32 secret from `~/.config/quish/totp`. Needs the `pam` feature for the
    /// password first factor. Overridden by the `--totp` CLI flag. No effect in
    /// dev mode (use `--dev-insecure-totp-secret` there).
    pub totp: Option<bool>,
    /// Require TOTP for every public-key format, independently of PAM.
    pub pubkey_totp: Option<bool>,
    /// Users permitted to log in. Empty or unset = every authenticated user is
    /// allowed. A non-empty list is an exhaustive allowlist (sshd-like); anyone
    /// not named is refused even after a valid credential. `deny_users` still
    /// wins over this. Overridden wholesale by any `--allow-user` CLI flag.
    /// Takes effect in both dev and privsep (daemon) modes.
    pub allow_users: Option<Vec<String>>,
    /// Users refused even if they authenticate. Always wins over `allow_users`.
    /// In privsep mode this covers all names sharing their Unix UIDs.
    /// Overridden wholesale by any `--deny-user` CLI flag. Takes effect in both
    /// dev and privsep (daemon) modes.
    pub deny_users: Option<Vec<String>>,
    /// Require a composite public-key proof for these users on every login.
    /// In privsep mode this covers all names sharing their Unix UIDs.
    /// Overridden wholesale by any `--require-composite-user` CLI flag.
    pub require_composite_users: Option<Vec<String>>,
    /// OIDC bearer auth (experimental). Config-file only — there are no CLI flags
    /// for it this slice. When present, a validated JWT (a `Bearer` value
    /// containing `.`) authenticates via a static, operator-provisioned JWKS
    /// file; see [`OidcConfig`]. Takes effect in both dev and privsep modes.
    pub oidc: Option<OidcConfig>,
}

impl FileConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))
    }
}

/// Refuse a secret path that no request can match.
pub fn check_path(path: &str) -> Result<()> {
    // Requests arrive normalized, for example without `..`.
    let matches = quish_webtransport::Url::parse(&format!("https://host{path}"))
        .is_ok_and(|url| url.path() == path);
    anyhow::ensure!(
        matches,
        "path {path:?} must start with '/' and be a plain URL path"
    );
    Ok(())
}

/// The `[oidc]` config table. Converted into [`quish_auth::oidc::OidcConfig`]
/// via [`OidcConfig::into_backend`], applying the built-in claim/age defaults.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// Trusted issuer profile. No algorithm negotiation from JWT headers.
    pub algorithm: Option<String>,
    /// Required `iss` claim value.
    pub issuer: String,
    /// Required `aud` claim value.
    pub audience: String,
    /// Path to a static JWKS document (JSON), re-read on each attempt.
    pub jwks_file: PathBuf,
    /// Local account for each `sub` claim. Only these can log in. Required, but
    /// optional here for a better error.
    pub users: Option<HashMap<String, String>>,
    /// Without meaning since `users` is required. Still accepted, so that a
    /// leftover line does not stop the server. Remove in 0.6.0.
    pub user_claim: Option<serde::de::IgnoredAny>,
    /// Max accepted token age (seconds), checked against the required `iat`.
    /// Defaults to 300.
    pub max_token_age_secs: Option<u64>,
}

impl OidcConfig {
    pub fn into_backend(self) -> Result<quish_auth::oidc::OidcConfig> {
        anyhow::ensure!(
            self.algorithm.as_deref().unwrap_or("EdDSA") == "EdDSA",
            "only EdDSA (Ed25519) is supported for oidc.algorithm"
        );
        let users = self.users.context(
            "[oidc] needs a map from each token's `sub` claim to a local account; add\n\n    \
             [oidc.users]\n    \"<sub>\" = \"<account>\"\n\n\
             The README explains how to find a `sub` under \"OIDC bearer\"",
        )?;
        if self.user_claim.is_some() {
            tracing::warn!(
                "oidc.user_claim has no effect any more and 0.6.0 will refuse it; remove it"
            );
        }
        let config = quish_auth::oidc::OidcConfig {
            users,
            issuer: self.issuer,
            audience: self.audience,
            jwks_file: self.jwks_file,
            max_token_age_secs: self
                .max_token_age_secs
                .unwrap_or(quish_auth::oidc::DEFAULT_MAX_TOKEN_AGE_SECS),
        };
        config.validate()?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_paths_that_a_request_can_match_are_accepted() {
        for path in ["/", "/quish", "/a/b-c_~", "/caf%C3%A9"] {
            check_path(path).unwrap();
        }
        for path in [
            "",
            "quish",
            "/a?b",
            "/a#b",
            "/a b",
            "https://host/a",
            "*",
            "/a/../b",
            "/é",
        ] {
            assert!(check_path(path).is_err(), "{path}");
        }
    }

    /// The commented example must work once it is uncommented.
    #[test]
    fn shipped_oidc_example_parses() {
        let text = include_str!("../../dist/server.toml");
        let (_, example) = text.split_once("# [oidc]\n").unwrap();
        let example: String = example
            .lines()
            .map(|line| line.strip_prefix("# ").unwrap().to_owned() + "\n")
            .collect();
        let config: FileConfig = toml::from_str(&format!("[oidc]\n{example}")).unwrap();
        let users = config.oidc.unwrap().users.unwrap();
        assert_eq!(users["auth0|5f7c8ec7c33c6c004bbafe82"], "alice");
        assert!(toml::from_str::<FileConfig>(&format!("[oidc]\nuser = 1\n{example}")).is_err());
    }

    #[test]
    fn oidc_requires_a_map_and_tolerates_a_leftover_claim() {
        let mut jwks = tempfile::NamedTempFile::new().unwrap();
        // The public key of RFC 8037, appendix A.
        let key = r#"{"keys":[{"kty":"OKP","crv":"Ed25519",
            "x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#;
        std::io::Write::write_all(&mut jwks, key.as_bytes()).unwrap();
        let load = |extra: &str| {
            let table = format!(
                "issuer='i'\naudience='a'\njwks_file='{}'\n{extra}",
                jwks.path().display()
            );
            toml::from_str::<OidcConfig>(&table).unwrap().into_backend()
        };
        for extra in ["", "user_claim='email'"] {
            let error = load(extra).unwrap_err().to_string();
            assert!(error.contains("[oidc.users]"), "{error}");
        }
        let config = load("user_claim='email'\n[users]\nabc='alice'").unwrap();
        assert_eq!(config.users["abc"], "alice");
    }

    /// The packaged service starts from this file alone, without flags.
    #[test]
    fn shipped_config_is_enough_for_the_packaged_service() {
        let config: FileConfig = toml::from_str(include_str!("../../dist/server.toml")).unwrap();
        assert_eq!(config.listen, Some("[::]:443".parse().unwrap()));
        assert_eq!(config.privsep_user.as_deref(), Some("quish"));
        assert_eq!(config.privsep_dir.as_deref(), Some("/run/quishd"));
        assert_eq!(
            config.host_key.as_deref(),
            Some(Path::new("/var/lib/quishd/host_key.der"))
        );
    }
}
