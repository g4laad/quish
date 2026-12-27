//! Certificate pins for the resolved host and port, independent of user and path.
//! Bare digests retain the classical floor. A stricter pin prefixes its digest
//! with the required profile, so legacy readers fail closed. A rotation is
//! one record, so a failed update can never publish just half the trust policy.

use std::{
    borrow::Cow,
    fs,
    io::{ErrorKind, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::OnceLock,
    time::UNIX_EPOCH,
};

use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{FlockOperation, OFlags, flock};
use rustls::pki_types::{ServerName, UnixTime};

use crate::connect::WebPki;

const MAX_WINDOW: u64 = 7 * 24 * 60 * 60;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum Minimum {
    #[default]
    Classical,
    P384,
}

impl Minimum {
    fn check(self, scheme: rustls::SignatureScheme) -> Result<()> {
        use rustls::SignatureScheme::{ECDSA_NISTP256_SHA256, ECDSA_NISTP384_SHA384};
        ensure!(
            scheme == ECDSA_NISTP384_SHA384
                || (self == Self::Classical && scheme == ECDSA_NISTP256_SHA256),
            "host signature {scheme:?} does not meet {self:?} minimum"
        );
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Pin {
    digest: String,
    minimum: Minimum,
}

impl Pin {
    fn parse(field: &str) -> Result<Self> {
        let (minimum, digest) = match field.strip_prefix("p384:") {
            Some(digest) => (Minimum::P384, digest),
            None => (Minimum::Classical, field),
        };
        Ok(Self {
            digest: fingerprint(digest)?,
            minimum,
        })
    }
}

impl std::fmt::Display for Pin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.minimum == Minimum::P384 {
            f.write_str("p384:")?;
        }
        f.write_str(&self.digest)
    }
}

#[derive(clap::Subcommand, Debug)]
pub(crate) enum Action {
    /// List pins and rotations (old, new, start in Unix ns, expiry in Unix seconds, login state).
    List,
    /// Pin a new HOST:PORT using the SHA-256 verified over an independent trusted channel.
    Add {
        #[arg(value_parser = host_key, value_name = "HOST:PORT")]
        host: String,
        #[arg(value_parser = fingerprint)]
        sha256: String,
        /// Minimum TLS host signature for this pin.
        #[arg(long, value_enum, default_value_t)]
        minimum: Minimum,
    },
    /// Stage an independently verified replacement. The old pin expires at the deadline.
    Rotate {
        #[arg(value_parser = host_key, value_name = "HOST:PORT")]
        host: String,
        #[arg(value_parser = fingerprint)]
        old_sha256: String,
        #[arg(value_parser = fingerprint)]
        new_sha256: String,
        /// Maximum overlap in seconds (1 to 604800).
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=MAX_WINDOW))]
        window_secs: u64,
        /// Minimum for the replacement (defaults to the current minimum).
        #[arg(long, value_enum)]
        minimum: Option<Minimum>,
    },
    /// Retire the old pin after a fresh successful login with the replacement.
    Retire {
        #[arg(value_parser = host_key, value_name = "HOST:PORT")]
        host: String,
        #[arg(value_parser = fingerprint)]
        old_sha256: String,
        #[arg(value_parser = fingerprint)]
        new_sha256: String,
    },
    /// Undo a rotation, for example with a mistyped replacement. Only the old pin
    /// remains. Not available once that has expired.
    Cancel {
        #[arg(value_parser = host_key, value_name = "HOST:PORT")]
        host: String,
        #[arg(value_parser = fingerprint)]
        old_sha256: String,
        #[arg(value_parser = fingerprint)]
        new_sha256: String,
    },
    /// Remove a decommissioned host. Not available during rotation.
    Remove {
        #[arg(value_parser = host_key, value_name = "HOST:PORT")]
        host: String,
    },
}

impl Action {
    pub(crate) fn run(self) -> Result<()> {
        self.apply(&known_hosts_path()?)
    }

    pub(crate) fn apply(self, path: &Path) -> Result<()> {
        match self {
            Self::List => {
                for line in read(path)?.lines().filter(|l| !l.trim().is_empty()) {
                    println!("{line}");
                }
                Ok(())
            }
            Self::Add {
                host,
                sha256,
                minimum,
            } => add(
                path,
                &host,
                Pin {
                    digest: sha256,
                    minimum,
                },
            ),
            Self::Rotate {
                host,
                old_sha256,
                new_sha256,
                window_secs,
                minimum,
            } => update(path, &host, |pins| {
                let mut pins = pins.context("no pin for this host and port")?;
                ensure!(pins.rotation.is_none(), "rotation already in progress");
                ensure!(
                    pins.current.digest == old_sha256,
                    "old fingerprint does not match"
                );
                let minimum = minimum.unwrap_or(pins.current.minimum);
                ensure!(
                    pins.current.minimum == Minimum::Classical || minimum == pins.current.minimum,
                    "cannot lower host assurance during rotation"
                );
                ensure!(new_sha256 != old_sha256, "replacement must be different");
                let now = UNIX_EPOCH.elapsed()?;
                pins.rotation = Some(Rotation {
                    replacement: Pin {
                        digest: new_sha256,
                        minimum,
                    },
                    started_ns: now.as_nanos(),
                    expires: now.as_secs() + window_secs,
                    verified: false,
                });
                Ok(Change::Write(pins))
            }),
            Self::Retire {
                host,
                old_sha256,
                new_sha256,
            } => update(path, &host, |pins| {
                let (_, rotation) = matching_rotation(pins, &old_sha256, &new_sha256)?;
                ensure!(
                    rotation.verified,
                    "a fresh successful login with the replacement certificate is required"
                );
                Ok(Change::Write(Pins::single(rotation.replacement)))
            }),
            Self::Cancel {
                host,
                old_sha256,
                new_sha256,
            } => update(path, &host, |pins| {
                let (current, rotation) = matching_rotation(pins, &old_sha256, &new_sha256)?;
                // Never bring a pin back that the deadline has already ended.
                ensure!(
                    UNIX_EPOCH.elapsed()?.as_secs() < rotation.expires,
                    "the old pin has expired; only the replacement can be used"
                );
                Ok(Change::Write(Pins::single(current)))
            }),
            Self::Remove { host } => update(path, &host, |pins| {
                let Some(pins) = pins else {
                    eprintln!("quish: no pinned key for {host}");
                    return Ok(Change::Keep);
                };
                ensure!(pins.rotation.is_none(), "cannot remove a rotating host");
                Ok(Change::Remove)
            }),
        }
    }
}

pub(crate) fn known_hosts_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME not set")?;
    ensure!(!home.is_empty(), "HOME not set");
    Ok(PathBuf::from(home).join(".config/quish/known_hosts"))
}

fn host_key(input: &str) -> Result<String> {
    Ok(normalized_host(input)?.into_owned())
}

// Normalize legacy records too. Avoid allocating for every unrelated host in
// the common case of canonical DNS or IPv4 records.
fn normalized_host(input: &str) -> Result<Cow<'_, str>> {
    let (host, digits) = input.rsplit_once(':').context("expected host:port")?;
    ensure!(
        digits.bytes().all(|b| b.is_ascii_digit()),
        "invalid host port"
    );
    let port: u16 = digits.parse().context("invalid host port")?;
    ensure!(port != 0, "invalid host port");
    if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let ip: std::net::Ipv6Addr = ip.parse().context("invalid IPv6 host")?;
        return Ok(Cow::Owned(format!("[{ip}]:{port}")));
    }
    ensure!(!host.contains(':'), "expected [IPv6]:port");
    ServerName::try_from(host).context("invalid host name")?;
    if !host.ends_with('.')
        && !host.bytes().any(|b| b.is_ascii_uppercase())
        && !digits.starts_with('0')
    {
        return Ok(Cow::Borrowed(input));
    }
    let mut key = format!("{}:{port}", host.trim_end_matches('.'));
    key.make_ascii_lowercase();
    Ok(Cow::Owned(key))
}

fn fingerprint(input: &str) -> Result<String> {
    ensure!(
        input.len() == 64 && input.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected a 64-digit hexadecimal SHA-256 certificate fingerprint"
    );
    Ok(input.to_ascii_lowercase())
}

#[derive(Debug, PartialEq, Eq)]
struct Pins {
    current: Pin,
    rotation: Option<Rotation>,
}

#[derive(Debug, PartialEq, Eq)]
struct Rotation {
    replacement: Pin,
    // Distinguish even rotations of the same pair staged in the same second.
    started_ns: u128,
    expires: u64,
    verified: bool,
}

impl Rotation {
    fn start(&self) -> Result<u64> {
        Ok(u64::try_from(self.started_ns / 1_000_000_000)?)
    }
}

impl Pins {
    fn single(current: Pin) -> Self {
        Self {
            current,
            rotation: None,
        }
    }

    fn parse(mut fields: std::str::SplitAsciiWhitespace<'_>) -> Result<Self> {
        let first = fields.next().context("missing fingerprint")?;
        let pins = if first == "rotate" {
            let current = Pin::parse(fields.next().context("missing old fingerprint")?)?;
            let rotation = Rotation {
                replacement: Pin::parse(fields.next().context("missing new fingerprint")?)?,
                started_ns: fields.next().context("missing start")?.parse()?,
                expires: fields.next().context("missing expiry")?.parse()?,
                verified: match fields.next() {
                    Some("pending") => false,
                    Some("verified") => true,
                    _ => bail!("invalid rotation login state"),
                },
            };
            ensure!(
                current.digest != rotation.replacement.digest
                    && (current.minimum == Minimum::Classical
                        || current.minimum == rotation.replacement.minimum)
                    && (1..=MAX_WINDOW)
                        .contains(&rotation.expires.saturating_sub(rotation.start()?)),
                "invalid rotation"
            );
            Self {
                current,
                rotation: Some(rotation),
            }
        } else {
            Self::single(Pin::parse(first)?)
        };
        ensure!(fields.next().is_none(), "unexpected pin fields");
        Ok(pins)
    }

    fn write(&self, out: &mut impl Write, host: &str) -> Result<()> {
        if let Some(r) = &self.rotation {
            let state = if r.verified { "verified" } else { "pending" };
            writeln!(
                out,
                "{host} rotate {} {} {} {} {state}",
                self.current, r.replacement, r.started_ns, r.expires
            )?;
        } else {
            writeln!(out, "{host} {}", self.current)?;
        }
        Ok(())
    }

    fn verify(&self, host: &str, fp: &str, now: u64) -> Result<Minimum> {
        if let Some(r) = &self.rotation {
            ensure!(now >= r.start()?, "rotation for {host} is not yet valid");
            if fp == r.replacement.digest {
                return Ok(r.replacement.minimum);
            }
            ensure!(
                fp != self.current.digest || now < r.expires,
                "old certificate pin expired for {host}"
            );
        }
        ensure!(
            fp == self.current.digest,
            "host key mismatch for {host} — possible MITM; refusing to connect. \
             Verify any replacement through an independent trusted channel before rotating."
        );
        Ok(self.current.minimum)
    }
}

fn read(path: &Path) -> Result<String> {
    let dir = path.parent().context("missing known_hosts directory")?;
    let parent = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => return Err(e).context("checking known_hosts directory"),
    };
    ensure!(
        parent.is_dir()
            && parent.mode() & 0o022 == 0
            && (parent.uid() == rustix::process::geteuid().as_raw() || parent.uid() == 0),
        "known_hosts directory must be owned by the current user or root, not a symlink or writable by group or others"
    );
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let mut file = match fs::File::options()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => return Err(e).context("opening known_hosts"),
    };
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.mode() & 0o022 == 0
            && (meta.uid() == parent.uid() || meta.uid() == 0),
        "known_hosts must be a regular file owned by the directory owner or root and not writable by group or others"
    );
    let mut contents = String::new();
    file.read_to_string(&mut contents)
        .context("reading known_hosts")?;
    Ok(contents)
}

fn lookup(contents: &str, host: &str) -> Result<Option<(usize, Pins)>> {
    let mut found = None;
    for (index, line) in contents.lines().enumerate() {
        let mut fields = line.split_ascii_whitespace();
        let Some(key) = fields.next() else { continue };
        if key.starts_with('#') {
            continue;
        }
        let key = normalized_host(key)
            .with_context(|| format!("invalid known_hosts line {}", index + 1))?;
        if key == host {
            ensure!(found.is_none(), "duplicate known_hosts entries for {host}");
            let pins = Pins::parse(fields).with_context(|| format!("invalid pin for {host}"))?;
            found = Some((index, pins));
        }
    }
    Ok(found)
}

/// The current pin and its rotation, if they are exactly what the user named.
fn matching_rotation(pins: Option<Pins>, old: &str, new: &str) -> Result<(Pin, Rotation)> {
    let pins = pins.context("no pin for this host and port")?;
    let rotation = pins.rotation.context("no rotation in progress")?;
    ensure!(
        pins.current.digest == old && rotation.replacement.digest == new,
        "fingerprints do not match this rotation"
    );
    Ok((pins.current, rotation))
}

enum Change {
    Write(Pins),
    Remove,
    Keep,
}

fn add(path: &Path, host: &str, fp: Pin) -> Result<()> {
    update(path, host, |pins| {
        ensure!(pins.is_none(), "a pin already exists for {host}");
        Ok(Change::Write(Pins::single(fp)))
    })
}

fn update(
    path: &Path,
    host: &str,
    change: impl FnOnce(Option<Pins>) -> Result<Change>,
) -> Result<()> {
    let dir = path.parent().context("missing known_hosts directory")?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    // Lock the directory, not the file whose inode changes with every rename.
    let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let lock = fs::File::options()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(dir)?;
    flock(&lock, FlockOperation::LockExclusive)?;
    let contents = read(path)?;
    let (index, pins) = lookup(&contents, host)?.unzip();
    let change = change(pins)?;
    if matches!(change, Change::Keep) {
        return Ok(());
    }
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    for (i, line) in contents.lines().enumerate() {
        if Some(i) != index {
            writeln!(tmp, "{line}")?;
        }
    }
    if let Change::Write(pins) = change {
        pins.write(&mut tmp, host)?;
    }
    tmp.as_file().sync_all()?;
    tmp.persist(path)
        .map_err(|e| e.error)
        .context("replacing known_hosts")?;
    lock.sync_all()?;
    Ok(())
}

/// One verifier per fresh QUIC connection. Only a handshake that saw the staged
/// replacement can supply login evidence for that exact rotation.
#[derive(Debug)]
pub(crate) struct Host {
    path: PathBuf,
    key: String,
    /// The only certificate to accept, once it was approved or connected to.
    expected: Option<String>,
    presented: OnceLock<()>,
    unknown: OnceLock<String>,
    approval: OnceLock<Approval>,
}

#[derive(Debug)]
enum Trust {
    Pin(Minimum),
    WebPki(WebPki),
}

#[derive(Debug)]
struct Approval {
    fingerprint: String,
    trust: Trust,
    signature: OnceLock<rustls::SignatureScheme>,
    pending: Option<Pins>,
}

impl Host {
    pub(crate) fn for_target(key: &str) -> Result<Self> {
        Self::new(known_hosts_path()?, key)
    }

    pub(crate) fn new(path: PathBuf, key: &str) -> Result<Self> {
        Ok(Self {
            path,
            key: host_key(key)?,
            expected: None,
            presented: OnceLock::new(),
            unknown: OnceLock::new(),
            approval: OnceLock::new(),
        })
    }

    /// Verify another connection to the same host, for exactly this certificate.
    fn expecting(&self, fingerprint: &str) -> Self {
        Self {
            path: self.path.clone(),
            key: self.key.clone(),
            expected: Some(fingerprint.to_owned()),
            presented: OnceLock::new(),
            unknown: OnceLock::new(),
            approval: OnceLock::new(),
        }
    }

    /// Trust for reconnecting. It must hold again, and for the same certificate.
    pub(crate) fn reconnect(&self) -> Result<Self> {
        let approval = self.approval.get().context("missing host verification")?;
        Ok(self.expecting(&approval.fingerprint))
    }

    /// Whether a server showed any certificate. If the connection failed after
    /// that, trust was the question, and no other address may answer it.
    pub(crate) fn presented(&self) -> bool {
        self.presented.get().is_some()
    }

    /// The host and the certificate fingerprint that need the user's approval,
    /// if that is why the handshake failed.
    pub(crate) fn unknown(&self) -> Option<(&str, &str)> {
        Some((&self.key, self.unknown.get()?))
    }

    /// Pin the certificate that the user approved. The result verifies the next
    /// connection and accepts no other certificate.
    pub(crate) fn enroll(&self) -> Result<Self> {
        let fp = self.unknown.get().context("no certificate to approve")?;
        add(
            &self.path,
            &self.key,
            Pin {
                digest: fp.clone(),
                minimum: Minimum::Classical,
            },
        )?;
        eprintln!("quish: pinned new host key for {} (SHA-256 {fp})", self.key);
        Ok(self.expecting(fp))
    }

    fn pins(&self) -> Result<Option<Pins>> {
        Ok(lookup(&read(&self.path)?, &self.key)?.map(|(_, pins)| pins))
    }

    pub(crate) fn verify(
        &self,
        der: &[u8],
        now: u64,
        webpki: impl FnOnce() -> Option<WebPki>,
    ) -> Result<()> {
        let _ = self.presented.set(());
        let fp = quish_proto::cert_fingerprint(der);
        ensure!(
            self.expected
                .as_ref()
                .is_none_or(|expected| *expected == fp),
            "{} presented a different certificate than a moment ago — \
             possible MITM; refusing to connect",
            self.key
        );
        let pins = self.pins()?;
        let trust = if let Some(pins) = &pins {
            Trust::Pin(pins.verify(&self.key, &fp, now)?)
        } else if let Some(proof) = webpki() {
            Trust::WebPki(proof)
        } else {
            let _ = self.unknown.set(fp);
            bail!("unknown host key for {}", self.key);
        };
        let pending = pins.filter(|p| {
            p.rotation
                .as_ref()
                .is_some_and(|r| r.replacement.digest == fp && !r.verified)
        });
        self.approval
            .set(Approval {
                fingerprint: fp,
                trust,
                signature: OnceLock::new(),
                pending,
            })
            .map_err(|_| anyhow::anyhow!("host verifier reused"))
    }

    /// Only called after cryptographic verification of TLS CertificateVerify.
    pub(crate) fn verified_signature(&self, scheme: rustls::SignatureScheme) -> Result<()> {
        let approval = self.approval.get().context("missing host verification")?;
        let minimum = match approval.trust {
            Trust::Pin(minimum) => minimum,
            Trust::WebPki(_) => Minimum::Classical,
        };
        minimum.check(scheme)?;
        approval
            .signature
            .set(scheme)
            .map_err(|_| anyhow::anyhow!("duplicate host signature"))
    }

    fn checked_approval(&self) -> Result<(&Approval, Option<Pins>)> {
        let approval = self.approval.get().context("missing host verification")?;
        let scheme = *approval
            .signature
            .get()
            .context("missing TLS CertificateVerify")?;
        let pins = self.pins()?;
        if let Some(pins) = &pins {
            let minimum =
                pins.verify(&self.key, &approval.fingerprint, UnixTime::now().as_secs())?;
            minimum.check(scheme)?;
            if let Trust::Pin(original) = approval.trust {
                ensure!(minimum == original, "host pin policy changed");
            }
        } else {
            ensure!(
                matches!(approval.trust, Trust::WebPki(_)),
                "host pin removed"
            );
        }
        Ok((approval, pins))
    }

    /// A warm attach must still satisfy both the handshake decision and any
    /// current pin. It cannot enroll a host or count as a fresh rotation login.
    pub(crate) fn revalidate(&self) -> Result<()> {
        let (approval, _) = self.checked_approval()?;
        if let Trust::WebPki(proof) = &approval.trust {
            proof.revalidate(UnixTime::now())?;
        }
        Ok(())
    }

    pub(crate) fn before_login(&self) -> Result<Option<PendingLogin<'_>>> {
        let (approval, pins) = self.checked_approval()?;
        Ok(pins
            .filter(|pins| approval.pending.as_ref() == Some(pins))
            .map(|pins| PendingLogin { host: self, pins }))
    }
}

pub(crate) struct PendingLogin<'a> {
    host: &'a Host,
    pins: Pins,
}

impl PendingLogin<'_> {
    pub(crate) fn confirm(self) -> Result<()> {
        update(&self.host.path, &self.host.key, |current| {
            // Another process may have recorded the login or completed a
            // rotation while CONNECT was in flight. Never restore stale pins.
            if current.as_ref() != Some(&self.pins) {
                return Ok(Change::Keep);
            }
            let mut pins = self.pins;
            pins.rotation.as_mut().context("missing rotation")?.verified = true;
            Ok(Change::Write(pins))
        })
    }
}

#[cfg(test)]
mod tests;
