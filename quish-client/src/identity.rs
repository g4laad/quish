//! Key files, their passphrases, and what signs a login.

use std::path::Path;

use anyhow::{Context, Result, bail};
use quish_auth::pubkey::{Identity, KeyFile};
use tokio::task::spawn_blocking;
use zeroize::Zeroizing;

use crate::{
    agent::Agent,
    prompt::{self, Asker},
};

const ATTEMPTS: usize = 3;

/// Whatever signs a login with the chosen key.
pub(crate) enum Signer {
    File(Box<Identity>),
    Agent(Agent),
}

impl Signer {
    /// Read the file. If its private key is encrypted or absent, look for the key in
    /// the SSH agent before asking for a passphrase.
    pub(crate) async fn open(path: &Path, asker: &Asker) -> Result<Self> {
        let name = path.display();
        match read(path)? {
            KeyFile::Private(identity) if !identity.is_locked() => Ok(Self::File(identity)),
            KeyFile::Private(identity) => match Agent::with_key(identity.public()).await {
                Ok(agent) => Ok(Self::Agent(agent)),
                Err(reason) => unlock(identity, path, asker)
                    .await
                    .map(Self::File)
                    // Without a terminal, the agent was the only chance.
                    .with_context(|| format!("{name} is encrypted ({reason:#})")),
            },
            KeyFile::Public(key) => Agent::with_key(&key)
                .await
                .map(Self::Agent)
                .with_context(|| format!("{name} is only a public key")),
        }
    }

    pub(crate) async fn prove(&self, user: &str, binding: &[u8; 32]) -> Result<String> {
        match self {
            Self::File(identity) => identity.prove(user, binding),
            // Never fall back to the passphrase: whoever refused does not want this login.
            Self::Agent(agent) => agent.prove(user, binding).await,
        }
    }
}

pub(crate) fn read(path: &Path) -> Result<KeyFile> {
    let contents = Zeroizing::new(std::fs::read(path).context("reading identity")?);
    KeyFile::from_openssh(&contents).with_context(|| format!("identity {}", path.display()))
}

async fn unlock(mut identity: Box<Identity>, path: &Path, asker: &Asker) -> Result<Box<Identity>> {
    let question = asker.name(&format!("Passphrase for {}: ", path.display()));
    for _ in 0..ATTEMPTS {
        let passphrase = prompt::ask(&question, false)
            .await
            .context("asking for the passphrase")?;
        let unlocked;
        (identity, unlocked) = spawn_blocking(move || {
            let unlocked = identity.unlock(&passphrase);
            (identity, unlocked)
        })
        .await?;
        if let Some(unlocked) = unlocked? {
            return Ok(Box::new(unlocked));
        }
    }
    bail!("wrong passphrase, or the file is damaged")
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
