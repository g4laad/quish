use std::{
    os::unix::fs::{PermissionsExt, symlink},
    sync::Arc,
};

use clap::Parser;
use proptest::prelude::*;
use quish_proto::cert_fingerprint;
use rustls::{client::WebPkiServerVerifier, pki_types::CertificateDer};

use super::*;

const HOST: &str = "example.com:4433";
const OLD: &[u8] = b"old certificate";
const NEW: &[u8] = b"new certificate";

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn seed(path: &Path, contents: impl AsRef<[u8]>) {
    fs::File::options()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(contents.as_ref())
        .unwrap();
}

fn command(path: &Path, args: &[&str]) -> Result<()> {
    let args = crate::Args::try_parse_from(
        ["quish", "known-hosts"]
            .into_iter()
            .chain(args.iter().copied()),
    )?;
    let Some(crate::Command::KnownHosts { action }) = args.action else {
        panic!("expected a known-hosts command");
    };
    action.apply(path)
}

fn verify(path: &Path, host: &str, der: &[u8], now: u64) -> Result<Host> {
    let host = Host::new(path.to_owned(), host)?;
    host.verify(der, now, || None)?;
    host.verified_signature(rustls::SignatureScheme::ECDSA_NISTP256_SHA256)?;
    Ok(host)
}

fn webpki_host(path: &Path) -> (Host, CertificateDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
    let der: CertificateDer<'static> = cert.cert.into();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), quish_tls::PROVIDER.clone())
            .build()
            .unwrap();
    let host = Host::new(path.to_owned(), HOST).unwrap();
    let name = ServerName::try_from("example.com").unwrap();
    let now = UnixTime::now();
    host.verify(&der, now.as_secs(), || {
        WebPki::verify(&verifier, &der, &[], &name, &[], now)
    })
    .unwrap();
    host.verified_signature(rustls::SignatureScheme::ECDSA_NISTP256_SHA256)
        .unwrap();
    (host, der)
}

#[test]
fn warm_tofu_requires_the_original_pin_without_asking_again() {
    let dir = private_dir();
    let path = dir.path().join("known_hosts");
    let first = Host::new(path.clone(), HOST).unwrap();
    assert!(first.verify(OLD, 0, || None).is_err());
    assert_eq!(
        first.unknown(),
        Some((HOST, cert_fingerprint(OLD).as_str()))
    );
    assert!(!path.exists());
    let host = first.enroll().unwrap();
    // Even without the new pin, only the approved certificate will do.
    command(&path, &["remove", HOST]).unwrap();
    assert!(host.verify(NEW, 0, || panic!("PKI fallback")).is_err());
    assert!(host.unknown().is_none());
    command(&path, &["add", HOST, &cert_fingerprint(OLD)]).unwrap();
    host.verify(OLD, 0, || None).unwrap();
    assert!(host.revalidate().is_err());
    host.verified_signature(rustls::SignatureScheme::ECDSA_NISTP256_SHA256)
        .unwrap();
    host.revalidate().unwrap();
    command(&path, &["remove", HOST]).unwrap();
    assert!(host.revalidate().is_err());
    assert!(read(&path).unwrap().is_empty());
    command(&path, &["add", HOST, &cert_fingerprint(NEW)]).unwrap();
    assert!(host.revalidate().is_err());
}

#[test]
fn warm_pin_rejects_a_policy_change_even_when_the_signature_still_qualifies() {
    let dir = private_dir();
    let path = dir.path().join("known_hosts");
    let old = cert_fingerprint(OLD);
    seed(&path, format!("{HOST} p384:{old}"));
    let host = Host::new(path.clone(), HOST).unwrap();
    host.verify(OLD, 0, || None).unwrap();
    host.verified_signature(rustls::SignatureScheme::ECDSA_NISTP384_SHA384)
        .unwrap();
    host.revalidate().unwrap();
    seed(&path, format!("{HOST} {old}"));
    assert!(host.revalidate().is_err());
}

#[test]
fn warm_web_pki_must_also_satisfy_new_pins_and_their_signature_floor() {
    let dir = private_dir();
    let path = dir.path().join("known_hosts");
    let (host, der) = webpki_host(&path);
    host.revalidate().unwrap();
    let fp = cert_fingerprint(&der);
    seed(&path, format!("{HOST} {fp}"));
    host.revalidate().unwrap();
    seed(&path, format!("{HOST} p384:{fp}"));
    assert!(host.revalidate().is_err());
    seed(&path, format!("{HOST} {}", cert_fingerprint(OLD)));
    assert!(host.revalidate().is_err());
}

#[test]
fn enrollment_accepts_only_the_out_of_band_digest_for_that_host_and_port() {
    let dir = private_dir();
    let path = dir.path().join("quish/known_hosts");
    let old = cert_fingerprint(OLD);
    command(&path, &["add", HOST, &old.to_uppercase()]).unwrap();
    assert_eq!(read(&path).unwrap(), format!("{HOST} {old}\n"));
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    verify(&path, "EXAMPLE.COM:4433", OLD, 0).unwrap();
    for key in ["other:4433", "example.com:443"] {
        assert!(verify(&path, key, OLD, 0).is_err());
    }
    let changed = cert_fingerprint(NEW);
    assert!(command(&path, &["add", HOST, &changed]).is_err());
    assert!(verify(&path, HOST, NEW, 0).is_err());
}

#[test]
fn legacy_pins_survive_an_unrelated_add_and_exact_removal() {
    let dir = private_dir();
    let path = dir.path().join("known_hosts");
    let old = cert_fingerprint(OLD);
    let legacy = format!("# local\n\n[0:0:0:0:0:0:0:1]:4433 {old}");
    seed(&path, &legacy);
    verify(&path, "[::1]:4433", OLD, 0).unwrap();
    command(&path, &["add", "[::1]:443", &cert_fingerprint(NEW)]).unwrap();
    command(&path, &["remove", "[::1]:443"]).unwrap();
    command(&path, &["remove", "[::1]:44"]).unwrap();
    assert_eq!(read(&path).unwrap(), format!("{legacy}\n"));
}

#[test]
fn malformed_endpoint_and_fingerprint_cannot_create_records() {
    let dir = private_dir();
    let path = dir.path().join("known_hosts");
    let old = cert_fingerprint(OLD);
    for key in [
        "example.com",
        "example.com:0",
        ":4433",
        "host:65536",
        "::1:4433",
        "user@host:4433",
        "host:4433/path",
        "a:1\nb:2",
    ] {
        assert!(command(&path, &["add", key, &old]).is_err(), "{key}");
    }
    for invalid in ["", "abcd", &"g".repeat(64), &format!("{old}\n")] {
        assert!(command(&path, &["add", HOST, invalid]).is_err());
    }
    assert!(!path.exists());
}

#[test]
fn rotation_requires_exact_old_pin_endpoint_and_bounded_window() {
    let dir = private_dir();
    let path = dir.path().join("known_hosts");
    let old = cert_fingerprint(OLD);
    let new = cert_fingerprint(NEW);
    command(&path, &["add", HOST, &old]).unwrap();
    for (host, from, to, window) in [
        ("other:4433", &old, &new, "300"),
        ("example.com:443", &old, &new, "300"),
        (HOST, &new, &old, "300"),
        (HOST, &old, &old, "300"),
        (HOST, &old, &new, "0"),
        (HOST, &old, &new, "604801"),
    ] {
        assert!(command(&path, &["rotate", host, from, to, "--window-secs", window]).is_err());
    }
    assert_eq!(read(&path).unwrap(), format!("{HOST} {old}\n"));
}

#[test]
fn deadline_blocks_old_certificate_even_mid_login_but_not_the_verified_replacement() {
    let dir = private_dir();
    let path = dir.path().join("known_hosts");
    let old = cert_fingerprint(OLD);
    let new = cert_fingerprint(NEW);
    seed(
        &path,
        format!("{HOST} rotate {old} {new} 1000000000 12 pending\n"),
    );
    assert!(verify(&path, HOST, OLD, 0).is_err());
    let previous = verify(&path, HOST, OLD, 11).unwrap();
    verify(&path, HOST, NEW, 11).unwrap();
    assert!(verify(&path, HOST, OLD, 12).is_err());
    assert!(previous.before_login().is_err());
    assert!(previous.revalidate().is_err());
    let replacement = verify(&path, HOST, NEW, 12).unwrap();
    replacement.revalidate().unwrap();
    let retire = ["retire", HOST, old.as_str(), new.as_str()];
    assert!(command(&path, &retire).is_err());
    replacement
        .before_login()
        .unwrap()
        .unwrap()
        .confirm()
        .unwrap();
    command(&path, &retire).unwrap();
    assert_eq!(read(&path).unwrap(), format!("{HOST} {new}\n"));
}

#[test]
fn retire_requires_this_rotation_and_a_fresh_login_to_the_new_certificate() {
    let dir = private_dir();
    let path = dir.path().join("known_hosts");
    let old = cert_fingerprint(OLD);
    let (before, der) = webpki_host(&path);
    let new = cert_fingerprint(&der);
    let retire = ["retire", HOST, old.as_str(), new.as_str()];
    command(&path, &["add", HOST, &old]).unwrap();
    command(&path, &["rotate", HOST, &old, &new, "--window-secs", "300"]).unwrap();
    let now = UnixTime::now().as_secs();
    let previous = verify(&path, HOST, OLD, now).unwrap();
    assert!(previous.before_login().unwrap().is_none());
    assert!(before.before_login().unwrap().is_none());
    assert!(verify(&path, HOST, b"other", now).is_err());
    assert!(command(&path, &["remove", HOST]).is_err());
    assert!(command(&path, &["rotate", HOST, &old, &new, "--window-secs", "300"]).is_err());
    let replacement = verify(&path, HOST, &der, now).unwrap();
    let first = replacement.before_login().unwrap().unwrap();
    let concurrent = replacement.before_login().unwrap().unwrap();
    assert!(command(&path, &retire).is_err());
    first.confirm().unwrap();
    assert!(command(&path, &["retire", HOST, &new, &old]).is_err());
    assert!(command(&path, &["retire", "other:4433", &old, &new]).is_err());
    command(&path, &retire).unwrap();
    concurrent.confirm().unwrap();
    assert!(previous.before_login().is_err());
    assert!(verify(&path, HOST, OLD, now).is_err());
    assert_eq!(read(&path).unwrap(), format!("{HOST} {new}\n"));
}

#[test]
fn cancel_restores_only_the_named_and_still_valid_old_pin() {
    let dir = private_dir();
    let path = dir.path().join("known_hosts");
    let old = cert_fingerprint(OLD);
    let typo = cert_fingerprint(b"typo");
    let cancel = ["cancel", HOST, old.as_str(), typo.as_str()];
    seed(&path, format!("{HOST} p384:{old}\nother:4433 {typo}\n"));
    assert!(command(&path, &cancel).is_err());
    command(
        &path,
        &["rotate", HOST, &old, &typo, "--window-secs", "300"],
    )
    .unwrap();
    for (host, from, to) in [
        (HOST, &typo, &old),
        (HOST, &old, &old),
        (HOST, &typo, &typo),
        ("other:4433", &old, &typo),
    ] {
        assert!(command(&path, &["cancel", host, from, to]).is_err());
    }
    command(&path, &cancel).unwrap();
    assert_eq!(
        read(&path).unwrap(),
        format!("other:4433 {typo}\n{HOST} p384:{old}\n")
    );
    // The right digest can now be staged.
    let new = cert_fingerprint(NEW);
    command(&path, &["rotate", HOST, &old, &new, "--window-secs", "300"]).unwrap();

    let expired = format!("{HOST} rotate {old} {typo} 1000000000 12 pending\n");
    seed(&path, &expired);
    assert!(command(&path, &cancel).is_err());
    assert_eq!(read(&path).unwrap(), expired);
}

#[test]
fn rotation_raises_the_floor_only_for_the_replacement_and_preserves_it() {
    use rustls::SignatureScheme::{ECDSA_NISTP256_SHA256, ECDSA_NISTP384_SHA384, ML_DSA_65};
    let dir = private_dir();
    let path = dir.path().join("known_hosts");
    let old = cert_fingerprint(OLD);
    let (prior, der) = webpki_host(&path);
    let new = cert_fingerprint(&der);
    let now = UnixTime::now().as_secs();
    command(&path, &["add", HOST, &old]).unwrap();
    command(
        &path,
        &[
            "rotate",
            HOST,
            &old,
            &new,
            "--window-secs",
            "300",
            "--minimum",
            "p384",
        ],
    )
    .unwrap();
    verify(&path, HOST, OLD, UnixTime::now().as_secs()).unwrap();
    assert!(prior.before_login().is_err());
    let replacement = Host::new(path.clone(), HOST).unwrap();
    replacement
        .verify(&der, UnixTime::now().as_secs(), || panic!("PKI fallback"))
        .unwrap();
    assert!(replacement.before_login().is_err());
    assert!(replacement.verified_signature(ML_DSA_65).is_err());
    assert!(
        replacement
            .verified_signature(ECDSA_NISTP256_SHA256)
            .is_err()
    );
    replacement
        .verified_signature(ECDSA_NISTP384_SHA384)
        .unwrap();
    replacement
        .before_login()
        .unwrap()
        .unwrap()
        .confirm()
        .unwrap();
    command(&path, &["retire", HOST, &old, &new]).unwrap();
    assert!(verify(&path, HOST, &der, now).is_err());
    assert!(
        command(
            &path,
            &[
                "rotate",
                HOST,
                &new,
                &old,
                "--window-secs",
                "300",
                "--minimum",
                "classical"
            ]
        )
        .is_err()
    );
    command(&path, &["rotate", HOST, &new, &old, "--window-secs", "300"]).unwrap();
    assert!(verify(&path, HOST, OLD, UnixTime::now().as_secs()).is_err());
}

const HOSTS: [&str; 2] = [HOST, "[::1]:4433"];
const CERTS: [&[u8]; 3] = [OLD, NEW, b"third certificate"];

/// Certificates are indices into `CERTS`.
#[derive(Clone, Debug)]
enum PinOp {
    Add {
        cert: usize,
        minimum: Minimum,
    },
    Rotate {
        old: usize,
        new: usize,
        minimum: Option<Minimum>,
    },
    Retire {
        old: usize,
        new: usize,
    },
    Cancel {
        old: usize,
        new: usize,
    },
    Remove,
    /// Connect to a server with this certificate and signature, and log in.
    Login {
        cert: usize,
        signature: Minimum,
    },
    /// Move the rotation's deadline into the past.
    Expire,
}

fn pin_op() -> impl Strategy<Value = PinOp> {
    let cert = || 0..CERTS.len();
    let minimum = || prop::sample::select(vec![Minimum::Classical, Minimum::P384]);
    prop_oneof![
        2 => (cert(), minimum()).prop_map(|(cert, minimum)| PinOp::Add { cert, minimum }),
        4 => (cert(), cert(), prop::option::of(minimum()))
            .prop_map(|(old, new, minimum)| PinOp::Rotate { old, new, minimum }),
        3 => (cert(), cert()).prop_map(|(old, new)| PinOp::Retire { old, new }),
        2 => (cert(), cert()).prop_map(|(old, new)| PinOp::Cancel { old, new }),
        1 => Just(PinOp::Remove),
        4 => (cert(), minimum()).prop_map(|(cert, signature)| PinOp::Login { cert, signature }),
        2 => Just(PinOp::Expire),
    ]
}

#[derive(Clone, Debug, PartialEq)]
struct Trusted {
    pin: (usize, Minimum),
    rotation: Option<Staged>,
}

#[derive(Clone, Debug, PartialEq)]
struct Staged {
    pin: (usize, Minimum),
    verified: bool,
    expired: bool,
}

impl PinOp {
    /// What one host may trust afterwards, or `None` if the step must fail.
    fn expected(&self, before: Option<Trusted>) -> Option<Option<Trusted>> {
        let single = |pin| {
            Some(Trusted {
                pin,
                rotation: None,
            })
        };
        let staged = |old, new| {
            let trusted = before.clone()?;
            let staged = trusted.rotation?;
            (trusted.pin.0 == old && staged.pin.0 == new).then_some((trusted.pin, staged))
        };
        match *self {
            Self::Add { cert, minimum } => before.is_none().then(|| single((cert, minimum))),
            Self::Rotate { old, new, minimum } => {
                let trusted = before.filter(|t| t.rotation.is_none() && t.pin.0 == old)?;
                let minimum = minimum.unwrap_or(trusted.pin.1);
                let lowered = trusted.pin.1 == Minimum::P384 && minimum == Minimum::Classical;
                (new != old && !lowered).then(|| {
                    let rotation = Some(Staged {
                        pin: (new, minimum),
                        verified: false,
                        expired: false,
                    });
                    Some(Trusted {
                        rotation,
                        ..trusted
                    })
                })
            }
            Self::Retire { old, new } => {
                let (_, staged) = staged(old, new)?;
                staged.verified.then(|| single(staged.pin))
            }
            Self::Cancel { old, new } => {
                let (pin, staged) = staged(old, new)?;
                (!staged.expired).then(|| single(pin))
            }
            Self::Remove => before.is_none_or(|t| t.rotation.is_none()).then_some(None),
            Self::Login { cert, signature } => {
                let mut trusted = before?;
                let minimum = match &mut trusted.rotation {
                    Some(staged) if staged.pin.0 == cert => {
                        staged.verified |=
                            signature == Minimum::P384 || staged.pin.1 == Minimum::Classical;
                        staged.pin.1
                    }
                    Some(staged) if staged.expired => return None,
                    _ if trusted.pin.0 == cert => trusted.pin.1,
                    _ => return None,
                };
                (signature == Minimum::P384 || minimum == Minimum::Classical)
                    .then_some(Some(trusted))
            }
            Self::Expire => Some(before.map(|mut trusted| {
                if let Some(staged) = &mut trusted.rotation {
                    staged.expired = true;
                }
                trusted
            })),
        }
    }

    fn apply(&self, path: &Path, host: &str) -> Result<()> {
        use rustls::SignatureScheme::{ECDSA_NISTP256_SHA256, ECDSA_NISTP384_SHA384};
        let fp = |cert: usize| cert_fingerprint(CERTS[cert]);
        let key = host.to_owned();
        let action = match *self {
            Self::Add { cert, minimum } => Action::Add {
                host: key,
                sha256: fp(cert),
                minimum,
            },
            Self::Rotate { old, new, minimum } => Action::Rotate {
                host: key,
                old_sha256: fp(old),
                new_sha256: fp(new),
                window_secs: 300,
                minimum,
            },
            Self::Retire { old, new } => Action::Retire {
                host: key,
                old_sha256: fp(old),
                new_sha256: fp(new),
            },
            Self::Cancel { old, new } => Action::Cancel {
                host: key,
                old_sha256: fp(old),
                new_sha256: fp(new),
            },
            Self::Remove => Action::Remove { host: key },
            Self::Login { cert, signature } => {
                let host = Host::new(path.to_owned(), host)?;
                host.verify(CERTS[cert], UnixTime::now().as_secs(), || None)?;
                host.verified_signature(match signature {
                    Minimum::Classical => ECDSA_NISTP256_SHA256,
                    Minimum::P384 => ECDSA_NISTP384_SHA384,
                })?;
                return match host.before_login()? {
                    Some(login) => login.confirm(),
                    None => Ok(()),
                };
            }
            Self::Expire => {
                return update(path, host, |pins| {
                    let Some(mut pins) = pins else {
                        return Ok(Change::Keep);
                    };
                    if let Some(rotation) = &mut pins.rotation {
                        rotation.started_ns = 1_000_000_000;
                        rotation.expires = 12;
                    }
                    Ok(Change::Write(pins))
                });
            }
        };
        action.apply(path)
    }
}

/// What the file says about `host`.
fn trusted(path: &Path, host: &str) -> Option<Trusted> {
    let pin = |pin: Pin| {
        let known = |cert: &&[u8]| cert_fingerprint(cert) == pin.digest;
        (CERTS.iter().position(known).unwrap(), pin.minimum)
    };
    let (_, pins) = lookup(&read(path).unwrap(), host).unwrap()?;
    Some(Trusted {
        pin: pin(pins.current),
        rotation: pins.rotation.map(|r| Staged {
            pin: pin(r.replacement),
            verified: r.verified,
            expired: r.expires <= UnixTime::now().as_secs(),
        }),
    })
}

proptest! {
    #[test]
    fn pins_change_only_as_asked_and_only_for_the_named_host(
        ops in prop::collection::vec((0..HOSTS.len(), pin_op()), 0..60),
    ) {
        let dir = private_dir();
        let path = dir.path().join("known_hosts");
        let others = format!("# local\nother:4433 {}\n", cert_fingerprint(OLD));
        seed(&path, &others);
        let mut expected = [None, None];
        for (host, op) in ops {
            let result = op.apply(&path, HOSTS[host]);
            let next = op.expected(expected[host].clone());
            prop_assert_eq!(result.is_ok(), next.is_some(), "{:?}: {:?}", op, result);
            if let Some(next) = next {
                expected[host] = next;
            }
            prop_assert_eq!(&HOSTS.map(|host| trusted(&path, host)), &expected, "{:?}", op);
            prop_assert!(read(&path).unwrap().starts_with(&others));
        }
    }
}

#[test]
fn unreadable_or_ambiguous_trust_never_falls_back_to_pki_or_prompt() {
    let dir = private_dir();
    let path = dir.path().join("known_hosts");
    let old = cert_fingerprint(OLD);
    let new = cert_fingerprint(NEW);
    let reject = || {
        let host = Host::new(path.clone(), HOST).unwrap();
        assert!(host.verify(NEW, 1, || panic!("PKI fallback")).is_err());
        assert!(host.unknown().is_none(), "TOFU fallback");
    };
    for contents in [
        format!("{HOST} {old}\n{HOST} {new}"),
        format!("{HOST} bogus"),
        format!("{HOST} rotate {old} {new} 0"),
        format!("{HOST} rotate {old} {new} 0 604801 pending"),
        format!("{HOST} rotate {old} {new} 0 10 unknown"),
        format!("{HOST} {old} extra"),
        format!("{HOST} pq:{new}"),
        format!("{HOST} rotate p384:{old} {new} 0 10 verified"),
    ] {
        seed(&path, contents);
        reject();
    }
    fs::write(&path, [0xff]).unwrap();
    reject();
    fs::write(&path, format!("{HOST} {new}")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    reject();
    fs::remove_file(&path).unwrap();
    symlink("missing", &path).unwrap();
    reject();
}

#[test]
fn insecure_directory_cannot_supply_trust_or_receive_an_enrollment() {
    let dir = private_dir();
    let path = dir.path().join("known_hosts");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o777)).unwrap();
    let host = Host::new(path.clone(), HOST).unwrap();
    assert!(host.verify(NEW, 0, || None).is_err());
    assert!(host.unknown().is_none());
    assert!(command(&path, &["add", HOST, &cert_fingerprint(NEW)]).is_err());
    assert!(!path.exists());
}

#[test]
fn unknown_untrusted_host_is_rejected_noninteractively_without_creating_a_pin() {
    let dir = private_dir();
    let path = dir.path().join("known_hosts");
    assert!(verify(&path, HOST, OLD, 0).is_err());
    assert!(!path.exists());
}

#[test]
fn interactive_enrollment_cannot_overwrite_a_concurrently_installed_pin() {
    let dir = private_dir();
    let path = dir.path().join("known_hosts");
    let host = Host::new(path.clone(), HOST).unwrap();
    assert!(host.verify(NEW, 0, || None).is_err());
    command(&path, &["add", HOST, &cert_fingerprint(OLD)]).unwrap();
    assert!(host.enroll().is_err());
    verify(&path, HOST, OLD, 0).unwrap();
}
