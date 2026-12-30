//! Private key files and their passphrases.

use std::path::Path;

use anyhow::{Context, Result, bail};
use quish_auth::pubkey::Identity;
use tokio::task::spawn_blocking;
use zeroize::Zeroizing;

use crate::prompt;

const ATTEMPTS: usize = 3;

pub(crate) fn read(path: &Path) -> Result<Identity> {
    let pem = Zeroizing::new(std::fs::read(path).context("reading identity")?);
    Identity::from_openssh(&pem).with_context(|| format!("identity {}", path.display()))
}

/// Read a key and ask for its passphrase if it has one.
pub(crate) async fn unlocked(path: &Path) -> Result<Identity> {
    let mut identity = read(path)?;
    let name = path.display();
    for _ in 0..ATTEMPTS {
        if !identity.is_locked() {
            return Ok(identity);
        }
        let passphrase = prompt::ask(&format!("Passphrase for {name}: "), false)
            .await
            .with_context(|| format!("{name} is encrypted and needs a passphrase"))?;
        let unlocking =
            move || Ok::<_, anyhow::Error>(identity.unlock(&passphrase)?.unwrap_or(identity));
        identity = spawn_blocking(unlocking)
            .await?
            .with_context(|| format!("identity {name}"))?;
    }
    if identity.is_locked() {
        bail!("wrong passphrase for {name}, or the file is damaged");
    }
    Ok(identity)
}

/// Ask for the passphrase of a new key until both entries match.
pub(crate) async fn new_passphrase() -> Result<Option<Zeroizing<String>>> {
    if !prompt::has_terminal() {
        eprintln!("quish: no terminal to ask for a passphrase; the private key is not encrypted");
        return Ok(None);
    }
    loop {
        let first = prompt::ask("Passphrase for the new key (empty for none): ", false).await?;
        let second = prompt::ask("Same passphrase again: ", false).await?;
        if first == second {
            return Ok(Some(first).filter(|passphrase| !passphrase.is_empty()));
        }
        eprintln!("The passphrases differ. Try again.");
    }
}
