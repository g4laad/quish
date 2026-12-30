//! Host key persistence and authentication backend configuration.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use nix::unistd::User;
use quish_auth::pubkey::PubkeyBackend;
use quish_auth::totp::{Secret, TotpBackend, Verifier};
use quish_auth::{AccountRegistry, AuthBackend, FirstFactor, Registry};
use rustls::SignatureScheme;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::sign::{CertifiedKey, Signer};
use tempfile::NamedTempFile;

pub(crate) fn generate_identity() -> Result<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)>
{
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])?.self_signed(&key)?;
    Ok((cert.into(), key.serialize_der().into()))
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn check_directory(path: &Path) -> Result<()> {
    let meta = parent(path)
        .symlink_metadata()
        .context("checking host identity directory")?;
    ensure!(
        meta.is_dir() && meta.uid() == nix::unistd::geteuid().as_raw() && meta.mode() & 0o022 == 0,
        "host identity directory must be owned by the daemon user and not writable by group or others"
    );
    Ok(())
}

fn read_file(path: &Path, private: bool) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    let mode = meta.mode() & 0o7777;
    let valid_mode = if private {
        matches!(mode, 0o400 | 0o600)
    } else {
        mode & 0o7133 == 0 && mode & 0o400 != 0
    };
    ensure!(
        meta.is_file() && meta.uid() == nix::unistd::geteuid().as_raw() && valid_mode,
        "invalid host identity file ownership or permissions: {}",
        path.display()
    );
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub(super) struct HostIdentity {
    pub cert: CertificateDer<'static>,
    pub signer: Box<dyn Signer>,
}

fn load_pair(key: &Path, cert: &Path) -> Result<HostIdentity> {
    let key = PrivatePkcs8KeyDer::from(read_file(key, true).context("reading host key")?);
    let cert = CertificateDer::from(read_file(cert, false).context("reading host certificate")?);
    let key = quish_tls::PROVIDER
        .key_provider
        .load_private_key(key.into())?;
    let mut pair = CertifiedKey::new(vec![cert], key);
    pair.keys_match()
        .context("matching host key and certificate")?;
    let signer = pair
        .key
        .choose_scheme(&[
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP256_SHA256,
        ])
        .context("host identity must use ECDSA P-384 or P-256")?;
    Ok(HostIdentity {
        cert: pair.cert.pop().context("missing host certificate")?,
        signer,
    })
}

pub(super) fn host_identity(path: &Path) -> Result<HostIdentity> {
    check_directory(path)?;
    load_pair(path, &path.with_extension("crt"))
}

fn stage(dir: &Path, data: &[u8]) -> Result<NamedTempFile> {
    // NamedTempFile creates the file privately (0600) before any bytes are written.
    let mut file = NamedTempFile::new_in(dir)?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    Ok(file)
}

pub(crate) fn provision(path: &Path) -> Result<String> {
    check_directory(path)?;
    let cert_path = path.with_extension("crt");
    ensure!(path != cert_path, "host key path must not end in .crt");
    for dest in [path, &cert_path] {
        match dest.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
            Ok(_) => anyhow::bail!("refusing to replace {}", dest.display()),
        }
    }

    let dir = parent(path);
    let (cert, key) = generate_identity()?;
    let staged_key = stage(dir, key.secret_pkcs8_der())?;
    let staged_cert = stage(dir, cert.as_ref())?;
    load_pair(staged_key.path(), staged_cert.path())?;

    // The certificate is the activation point. A crash between publishes leaves
    // a lone key; neither startup nor another provisioning run will replace it.
    staged_key
        .persist_noclobber(path)
        .context("publishing host key")?;
    staged_cert
        .persist_noclobber(cert_path)
        .context("publishing host certificate")?;
    File::open(dir)?.sync_all()?;
    Ok(quish_proto::cert_fingerprint(&cert))
}

pub(super) fn build_registry(
    totp: bool,
    pubkey_totp: bool,
    policy: quish_auth::UserPolicy,
    oidc: Option<quish_auth::oidc::OidcConfig>,
) -> Result<Arc<AccountRegistry>> {
    ensure!(
        !totp || cfg!(feature = "pam"),
        "totp requires a build with the pam feature"
    );
    let verifier = Verifier::new(per_user_totp_secret);
    let mut pubkey: Box<dyn AuthBackend> =
        Box::new(PubkeyBackend::with_resolver(Arc::new(per_user_keys)));
    if pubkey_totp {
        pubkey = Box::new(TotpBackend::new(pubkey, verifier.clone()));
    }
    let mut backends = vec![pubkey];
    #[cfg(feature = "pam")]
    {
        let mut password: Box<dyn AuthBackend> =
            Box::new(quish_auth::pam::PamBackend::new(|user, password, peer| {
                Box::pin(super::check::password(user, password, peer))
            }));
        if totp {
            password = Box::new(TotpBackend::new(password, verifier));
        }
        backends.push(password);
    }
    if let Some(oidc) = oidc {
        backends.push(Box::new(quish_auth::oidc::OidcBackend::new(oidc)));
    }
    let registry = Registry::new(backends, crate::FAIL_DELAY, policy)
        .with_account_ids(
            |name| Ok(crate::privdrop::find_user(name)?.map(|user| user.uid.as_raw())),
        )
        .context("resolving require_composite_users")?;
    let registry = registry.with_account_check(|user, peer, factor| {
        Box::pin(async move {
            check_account(&user, peer, factor)
                .await
                .inspect_err(|error| tracing::warn!(%user, %error, "refused a login"))
                .is_ok()
        })
    });
    Ok(Arc::new(registry))
}

/// Refuse the same accounts as OpenSSH: without an executable shell, refused by
/// PAM or, without PAM, locked.
async fn check_account(name: &str, peer: IpAddr, factor: FirstFactor) -> Result<()> {
    let user = name.to_owned();
    // The lookup may block.
    tokio::task::spawn_blocking(move || check_local_account(&user)).await??;
    #[cfg(feature = "pam")]
    // The PAM password backend already includes the account stage.
    if factor != FirstFactor::Password {
        super::check::account(name, peer).await?;
    }
    #[cfg(not(feature = "pam"))]
    let _ = (peer, factor);
    Ok(())
}

fn check_local_account(name: &str) -> Result<()> {
    let user = crate::privdrop::lookup_user(name)?;
    let shell = if user.shell.as_os_str().is_empty() {
        Path::new("/bin/sh")
    } else {
        &user.shell
    };
    let meta = shell
        .metadata()
        .with_context(|| format!("login shell {}", shell.display()))?;
    ensure!(
        meta.is_file() && meta.mode() & 0o111 != 0,
        "login shell {} is not executable",
        shell.display()
    );
    #[cfg(not(feature = "pam"))]
    {
        let shadow = match std::fs::read("/etc/shadow") {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            result => result.context("reading /etc/shadow")?,
        };
        ensure!(
            !is_locked(name, user.passwd.to_bytes(), &shadow),
            "the account is locked"
        );
    }
    Ok(())
}

/// Whether the `passwd` field or the account's line in `shadow` has the `!` that
/// `passwd -l` and `usermod -L` add. Accounts from a network directory may have
/// no such line.
#[cfg(not(feature = "pam"))]
fn is_locked(name: &str, passwd: &[u8], shadow: &[u8]) -> bool {
    let hash = shadow.split(|&b| b == b'\n').find_map(|line| {
        line.strip_prefix(name.as_bytes())?
            .strip_prefix(b":")?
            .split(|&b| b == b':')
            .next()
    });
    passwd.starts_with(b"!") || hash.is_some_and(|hash| hash.starts_with(b"!"))
}

/// Resolve a user's `~/.config/quish/authorized_keys` (root reads any home).
fn per_user_keys(user: &str) -> Option<PathBuf> {
    let u = User::from_name(user).ok()??;
    let path = u.dir.join(".config/quish/authorized_keys");
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    if let Err(error) = check_owner_only_writes(&path, &u.dir, u.uid.as_raw()) {
        tracing::warn!(%user, %error, "ignoring authorized_keys that others could change");
        return None;
    }
    Some(path)
}

/// Like OpenSSH's StrictModes: only the user or root may change `path` or any
/// directory leading to it from `home`. Anyone else could add a key and log in.
/// Follow directory symlinks, checking everything above a target outside `home`.
fn check_owner_only_writes(path: &Path, home: &Path, uid: u32) -> Result<()> {
    let check = |path: &Path, meta: std::fs::Metadata| {
        ensure!(
            [0, uid].contains(&meta.uid()) && meta.mode() & 0o022 == 0,
            "{} must belong to the user or root and not be writable by group or others",
            path.display()
        );
        Ok(())
    };
    check(path, path.symlink_metadata()?)?;
    let real_home = home.canonicalize()?;
    // Check each step as written, not only the final target: replacing a link
    // needs write access to the directory that holds it.
    for step in path.ancestors().skip(1) {
        let real = step.canonicalize()?;
        for dir in real.ancestors() {
            check(dir, dir.metadata()?)?;
            if dir == real_home {
                break;
            }
        }
        if step == home {
            break;
        }
    }
    Ok(())
}

/// Treat a missing, malformed or unsafe enrollment as an authentication failure.
fn per_user_totp_secret(user: &str) -> Option<Secret> {
    let u = User::from_name(user).ok()??;
    read_totp_secret(&u.dir.join(".config/quish/totp"), u.uid.as_raw())
}

fn read_totp_secret(path: &Path, uid: u32) -> Option<Secret> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.mode() & 0o077 != 0 || ![0, uid].contains(&meta.uid()) {
        return None;
    }
    let mut text = String::new();
    file.take(1025).read_to_string(&mut text).ok()?;
    if text.len() > 1024 {
        return None;
    }
    Secret::parse(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn private_dir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    #[test]
    fn monitor_rejects_unresolvable_composite_accounts_at_startup() {
        let policy = quish_auth::UserPolicy {
            require_composite_users: vec!["alice\0alias".into()],
            ..Default::default()
        };
        assert!(build_registry(false, false, policy, None).is_err());
    }

    #[cfg(not(feature = "pam"))]
    #[test]
    fn locked_accounts_are_recognized() {
        let shadow = b"bob:!$y$hash:1::\nalice:$y$hash:1::\nkeys:*:1::\nnew:!:1::\nali:!:1::\n";
        for (name, passwd, locked) in [
            ("alice", "x", false),
            ("bob", "x", true),
            ("new", "x", true),
            // No password, but not locked.
            ("keys", "x", false),
            ("ali", "x", true),
            ("remote", "x", false),
            ("remote", "!", true),
            ("alice", "!", true),
        ] {
            let actual = is_locked(name, passwd.as_bytes(), shadow);
            assert_eq!(actual, locked, "{name} {passwd}");
        }
    }

    #[test]
    fn public_key_mfa_is_independent_of_pam() {
        assert!(build_registry(false, true, Default::default(), None).is_ok());
        assert_eq!(
            build_registry(true, false, Default::default(), None).is_ok(),
            cfg!(feature = "pam")
        );
    }

    #[test]
    fn authorized_keys_path_must_be_writable_only_by_its_owner() {
        let home = private_dir();
        let home = home.path();
        let uid = nix::unistd::geteuid().as_raw();
        let mode = |path: &Path, mode| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap()
        };
        let config = home.join(".config");
        let dir = config.join("quish");
        let keys = dir.join("authorized_keys");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&keys, "").unwrap();
        mode(&config, 0o755);
        mode(&dir, 0o755);
        mode(&keys, 0o644);
        let check = || check_owner_only_writes(&keys, home, uid);
        check().unwrap();
        for (path, safe) in [
            (home, 0o700),
            (&config, 0o755),
            (&dir, 0o755),
            (&keys, 0o644),
        ] {
            for unsafe_bit in [0o020, 0o002] {
                mode(path, safe | unsafe_bit);
                let error = check().unwrap_err().to_string();
                assert!(error.starts_with(path.to_str().unwrap()), "{error}");
            }
            mode(path, safe);
        }
        check().unwrap();
        if uid != 0 {
            assert!(check_owner_only_writes(&keys, home, uid + 1).is_err());
        }

        // A link may lead elsewhere only through directories that are safe too.
        let real = home.join("dotfiles");
        fs::rename(&config, &real).unwrap();
        std::os::unix::fs::symlink(&real, &config).unwrap();
        check().unwrap();
        mode(&real, 0o775);
        assert!(check().is_err());
        mode(&real, 0o755);
        // The system's shared temporary directory is writable by everyone.
        let outside = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let target = outside.path().join("config");
        fs::rename(&real, &target).unwrap();
        fs::remove_file(&config).unwrap();
        std::os::unix::fs::symlink(&target, &config).unwrap();
        assert!(check().is_err());
    }

    #[test]
    fn totp_enrollment_must_be_a_small_private_file_of_the_user() {
        let dir = private_dir();
        let path = dir.path().join("totp");
        let uid = nix::unistd::geteuid().as_raw();
        let mode = |mode| fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        let read = || read_totp_secret(&path, uid).is_some();
        assert!(!read(), "missing file");
        const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        fs::write(&path, SECRET).unwrap();
        for (bits, accepted) in [(0o600, true), (0o400, true), (0o640, false), (0o602, false)] {
            mode(bits);
            assert_eq!(read(), accepted, "{bits:o}");
        }
        mode(0o600);
        if uid != 0 {
            assert!(read_totp_secret(&path, uid + 1).is_none());
        }
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read_totp_secret(&link, uid).is_none());
        fs::write(&path, format!("{SECRET}{}", " ".repeat(1024))).unwrap();
        assert!(!read(), "oversized file");
        fs::write(&path, "not base32!").unwrap();
        assert!(!read());
    }

    #[test]
    fn provision_once_and_restart_without_reissuance() {
        let dir = private_dir();
        let path = dir.path().join("host.der");
        assert!(host_identity(&path).is_err());
        let pin = provision(&path).unwrap();
        assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
        for _ in 0..2 {
            let identity = host_identity(&path).unwrap();
            assert_eq!(
                identity.signer.scheme(),
                SignatureScheme::ECDSA_NISTP384_SHA384
            );
            assert_eq!(quish_proto::cert_fingerprint(&identity.cert), pin);
            assert!(provision(&path).is_err());
        }
    }

    #[test]
    fn legacy_pair_is_preserved_and_other_algorithms_are_rejected() {
        let dir = private_dir();
        for alg in [
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ED25519,
            &rcgen::PKCS_ECDSA_P521_SHA512,
        ] {
            let key = rcgen::KeyPair::generate_for(alg).unwrap();
            let cert = rcgen::CertificateParams::default()
                .self_signed(&key)
                .unwrap();
            let path = dir.path().join("host.der");
            stage(dir.path(), &key.serialize_der())
                .unwrap()
                .persist(&path)
                .unwrap();
            stage(dir.path(), cert.der())
                .unwrap()
                .persist(path.with_extension("crt"))
                .unwrap();
            let result = host_identity(&path);
            if alg == &rcgen::PKCS_ECDSA_P256_SHA256 {
                let identity = result.unwrap();
                assert_eq!(
                    identity.signer.scheme(),
                    SignatureScheme::ECDSA_NISTP256_SHA256
                );
                assert_eq!(&identity.cert, cert.der());
            } else {
                assert!(result.is_err());
            }
        }
    }

    #[test]
    fn interrupted_provisioning_never_replaces_the_surviving_half() {
        for missing in ["crt", "der"] {
            let dir = private_dir();
            let path = dir.path().join("host.der");
            provision(&path).unwrap();
            let survivor = path.with_extension(if missing == "crt" { "der" } else { "crt" });
            let original = fs::read(&survivor).unwrap();
            fs::remove_file(path.with_extension(missing)).unwrap();
            assert!(host_identity(&path).is_err());
            assert!(provision(&path).is_err());
            assert_eq!(fs::read(survivor).unwrap(), original);
            assert!(!path.with_extension(missing).exists());
        }
    }

    #[test]
    fn rejects_insecure_files_and_same_curve_key_mismatch() {
        let dir = private_dir();
        let path = dir.path().join("host.der");
        let cert = path.with_extension("crt");
        provision(&path).unwrap();
        for (file, insecure) in [(&path, 0o644), (&cert, 0o666)] {
            fs::set_permissions(file, fs::Permissions::from_mode(insecure)).unwrap();
            assert!(host_identity(&path).is_err());
            fs::set_permissions(file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let (other, _) = generate_identity().unwrap();
        fs::write(cert, other).unwrap();
        assert!(host_identity(&path).is_err());
    }
}
